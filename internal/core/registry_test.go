package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cookieSite renews a session cookie and counts the renewals.
func cookieSite(t *testing.T) (*httptest.Server, *int) {
	t.Helper()
	renewals := 0
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renewals++
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "renewed", Path: "/"})
	}))
	t.Cleanup(site.Close)
	return site, &renewals
}
func siteProvider(name, origin string) Provider {
	return Provider{Name: name, Kind: "http", Origins: []string{origin}, RefreshURL: origin + "/renew", RefreshMethod: "GET", Response: ResponseMapping{RequireSetCookie: true}, RefreshIntervalSeconds: 3600, AllowHTTPLoopback: true}
}
func emptyManager(t *testing.T) (*Manager, *Vault, string) {
	t.Helper()
	v, dir := openTestVault(t)
	m, err := NewManager(v, Config{})
	if err != nil {
		t.Fatal(err)
	}
	return m, v, dir
}
func must[T any](t *testing.T) func(T, error) T {
	return func(out T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
}

func TestRegisteredProviderWorksAtOnceAndSurvivesRestart(t *testing.T) {
	site, renewals := cookieSite(t)
	m, v, dir := emptyManager(t)
	p := siteProvider("shop", site.URL)
	p.Proxy = "http://user:proxy-password@127.0.0.1:1"
	if r := must[Registration](t)(m.Register("shop", p, false)); !r.Changed || !r.Proxied {
		t.Fatalf("unexpected registration %+v", r)
	}
	if r := must[Registration](t)(m.Register("shop", p, false)); r.Changed {
		t.Fatal("repeating a registration must change nothing")
	}
	stored, err := os.ReadFile(filepath.Join(dir, providersFile))
	if err != nil || strings.Contains(string(stored), "proxy-password") {
		t.Fatal("the registration must be stored encrypted")
	}
	p.Proxy = ""
	must[Registration](t)(m.Register("shop", p, false)) // No session uses it yet.
	must[Metadata](t)(m.Import("alice", Import{Provider: "shop", CookieOrigin: site.URL, CookieHeader: "sid=first"}))

	restarted := must[*Manager](t)(NewManager(v, Config{}))
	must[Metadata](t)(restarted.Refresh("alice"))
	h := must[HeadersResult](t)(restarted.Headers("alice", site.URL))
	if h.Headers["Cookie"] != "sid=renewed" || *renewals != 1 {
		t.Fatalf("session does not work after a restart: %v, %d renewals", h.Headers, *renewals)
	}
}

func TestRegistrationCannotRedirectSavedCredentials(t *testing.T) {
	site, _ := cookieSite(t)
	stolen := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { stolen = true }))
	defer other.Close()
	m, _, _ := emptyManager(t)
	must[Registration](t)(m.Register("shop", siteProvider("shop", site.URL), false))
	must[Metadata](t)(m.Import("alice", Import{Provider: "shop", CookieOrigin: site.URL, CookieHeader: "sid=first"}))

	_, err := m.Register("shop", siteProvider("shop", other.URL), false)
	wantCode(t, err, "provider_conflict")
	must[Metadata](t)(m.Refresh("alice"))

	must[Registration](t)(m.Register("shop", siteProvider("shop", other.URL), true))
	if s := must[Metadata](t)(m.Status("alice")); s.Status != "configuration_error" {
		t.Fatalf("status %s", s.Status)
	}
	_, err = m.Headers("alice", other.URL)
	wantCode(t, err, "configuration_error")
	_, err = m.Refresh("alice")
	wantCode(t, err, "configuration_error")
	if stolen {
		t.Fatal("credentials reached the new origin")
	}
}

func TestRegistrationKeepsProxyAndPause(t *testing.T) {
	site, _ := cookieSite(t)
	m, _, _ := emptyManager(t)
	p := siteProvider("shop", site.URL)
	p.Proxy = "http://127.0.0.1:1"
	must[Registration](t)(m.Register("shop", p, false))
	must[Metadata](t)(m.Import("alice", Import{Provider: "shop", CookieOrigin: site.URL, CookieHeader: "sid=first"}))
	must[ProviderPause](t)(m.Pause("shop", 600))

	direct := p
	direct.Proxy = ""
	_, err := m.Register("shop", direct, false)
	wantCode(t, err, "provider_conflict") // Would silently drop the proxy.

	p.MinIntervalMS = 50 // Pacing changes nothing about the credentials.
	if r := must[Registration](t)(m.Register("shop", p, false)); !r.Changed || r.PausedUntil.IsZero() {
		t.Fatalf("the update was lost or lifted the pause: %+v", r)
	}
	must[Registration](t)(m.Register("shop", direct, true))
	if s := must[Metadata](t)(m.Status("alice")); s.Status != "ready" {
		t.Fatal("a proxy change must keep the session")
	}
}

func TestRegistrationRules(t *testing.T) {
	site, _ := cookieSite(t)
	fixed := siteProvider("fixed", site.URL)
	m, v, _ := managerFor(t, fixed)
	if r := must[Registration](t)(m.Register("fixed", fixed, false)); r.Changed {
		t.Fatal("the configuration file already defines it")
	}
	changed := fixed
	changed.RefreshIntervalSeconds = 60
	_, err := m.Register("fixed", changed, true)
	wantCode(t, err, "provider_conflict")
	wantCode(t, m.Unregister("fixed"), "provider_conflict")

	env := siteProvider("env", site.URL)
	env.ProxyEnv = "SOME_PROXY"
	_, err = m.Register("env", env, false)
	wantCode(t, err, "invalid_request")
	_, err = m.Register("other", siteProvider("shop", site.URL), false)
	wantCode(t, err, "invalid_request")

	must[Registration](t)(m.Register("shop", siteProvider("shop", site.URL), false))
	must[Metadata](t)(m.Import("alice", Import{Provider: "shop", CookieOrigin: site.URL, CookieHeader: "sid=first"}))
	wantCode(t, m.Unregister("shop"), "provider_in_use")
	if err := m.Forget("alice"); err != nil {
		t.Fatal(err)
	}
	if err := m.Unregister("shop"); err != nil {
		t.Fatal(err)
	}
	wantCode(t, m.Unregister("shop"), "not_found")

	// One program's unreadable registration must not stop the others.
	if err := v.SaveProviders(map[string]json.RawMessage{"future": json.RawMessage(`{"kind":"quantum"}`)}); err != nil {
		t.Fatal(err)
	}
	if n := len(must[*Manager](t)(NewManager(v, Config{Providers: []Provider{fixed}})).Providers()); n != 1 {
		t.Fatalf("%d providers", n)
	}
}

func TestAdoptMovesSessionsWithoutANewLogin(t *testing.T) {
	site, renewals := cookieSite(t)
	p := siteProvider("shop", site.URL)
	old, oldVault, oldDir := managerFor(t, p)
	for _, id := range []string{"alice", "taken"} {
		must[Metadata](t)(old.Import(id, Import{Provider: "shop", CookieOrigin: site.URL, CookieHeader: "sid=first"}))
	}
	must[ProviderPause](t)(old.Pause("shop", 600))

	// GALLETON_MASTER_KEY is the shared daemon's; the old vault has its own key.
	t.Setenv("GALLETON_MASTER_KEY", "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=")
	m, v, dir := emptyManager(t)
	_, err := m.Adopt(oldDir)
	wantCode(t, err, "vault_in_use")
	if err := oldVault.Close(); err != nil {
		t.Fatal(err)
	}
	r := must[Adoption](t)(m.Adopt(oldDir))
	if len(r.Adopted) != 0 || len(r.Kept) != 2 || r.Kept[0].Reason != "provider_not_registered" {
		t.Fatalf("adopted without the provider: %+v", r)
	}
	must[Registration](t)(m.Register("shop", p, false))
	must[Metadata](t)(m.Import("taken", Import{Provider: "shop", CookieOrigin: site.URL, CookieHeader: "sid=mine"}))
	r = must[Adoption](t)(m.Adopt(oldDir))
	if len(r.Adopted) != 1 || r.Adopted[0] != "alice" || len(r.Kept) != 1 || r.Kept[0].Reason != "id_in_use" {
		t.Fatalf("unexpected result %+v", r)
	}
	if m.Providers()[0].PausedUntil.IsZero() {
		t.Fatal("the pause did not move")
	}
	must[ProviderPause](t)(m.Resume("shop"))
	must[Metadata](t)(m.Refresh("alice"))
	if *renewals != 1 {
		t.Fatalf("%d renewals", *renewals)
	}
	if _, err := os.Stat(filepath.Join(oldDir, sessionFilename("alice"))); !os.IsNotExist(err) {
		t.Fatal("two vaults hold the session")
	}
	if _, err := os.Stat(filepath.Join(oldDir, sessionFilename("taken"))); err != nil {
		t.Fatal("a session that stayed was deleted")
	}
	if s := must[Metadata](t)(must[*Manager](t)(NewManager(v, Config{})).Status("alice")); s.Status != "ready" {
		t.Fatalf("not saved: %s", s.Status)
	}
	_, err = m.Adopt(dir)
	wantCode(t, err, "invalid_request")
	_, err = m.Adopt(filepath.Join(dir, "missing"))
	wantCode(t, err, "not_found")
}

// A crash between saving the copy and deleting the original leaves both.
func TestAdoptFinishesAnInterruptedMove(t *testing.T) {
	site, _ := cookieSite(t)
	p := siteProvider("shop", site.URL)
	old, oldVault, oldDir := managerFor(t, p)
	must[Metadata](t)(old.Import("alice", Import{Provider: "shop", CookieOrigin: site.URL, CookieHeader: "sid=first"}))
	original := filepath.Join(oldDir, sessionFilename("alice"))
	copied := must[[]byte](t)(os.ReadFile(original))
	oldVault.Close()
	m, _, _ := emptyManager(t)
	must[Registration](t)(m.Register("shop", p, false))
	must[Adoption](t)(m.Adopt(oldDir))
	must[Metadata](t)(m.Refresh("alice"))
	if err := os.WriteFile(original, copied, 0600); err != nil {
		t.Fatal(err)
	}
	if r := must[Adoption](t)(m.Adopt(oldDir)); len(r.Adopted) != 1 {
		t.Fatalf("unexpected result %+v", r)
	}
	if _, err := os.Stat(original); !os.IsNotExist(err) {
		t.Fatal("the original is still there")
	}
	if h := must[HeadersResult](t)(m.Headers("alice", site.URL)); h.Headers["Cookie"] != "sid=renewed" {
		t.Fatalf("the older copy replaced the newer one: %v", h.Headers)
	}
}

func TestStaticProviderOnlyStores(t *testing.T) {
	site, renewals := cookieSite(t)
	m, v, _ := emptyManager(t)
	p := Provider{Name: "shop", Kind: "static", Origins: []string{site.URL}, AllowHTTPLoopback: true}
	must[Registration](t)(m.Register("shop", p, false))
	s := must[Metadata](t)(m.Import("alice", Import{Provider: "shop", CookieOrigin: site.URL, CookieHeader: "sid=first"}))
	if !s.NextRefresh.IsZero() {
		t.Fatal("a renewal was scheduled")
	}
	must[Metadata](t)(m.Capture("alice", site.URL, []string{"sid=second; Path=/; Expires=" + time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)}))
	restarted := must[*Manager](t)(NewManager(v, Config{}))
	if h := must[HeadersResult](t)(restarted.Headers("alice", site.URL)); h.Headers["Cookie"] != "sid=second" {
		t.Fatalf("unexpected headers %v", h.Headers)
	}
	_, err := restarted.Refresh("alice")
	wantCode(t, err, "reauth_required")
	if _, err := restarted.Headers("alice", site.URL); err != nil || *renewals != 0 {
		t.Fatalf("a refused renewal must keep the session: %v, %d calls", err, *renewals)
	}
	_, err = m.Register("bad", Provider{Name: "bad", Kind: "static", Origins: p.Origins, RefreshURL: site.URL, AllowHTTPLoopback: true}, false)
	wantCode(t, err, "invalid_request")
}
