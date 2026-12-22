package core

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseSetCookiesPartial(t *testing.T) {
	const good = "access_token_web=a1; Path=/; Secure; HttpOnly"
	credentials := map[string]bool{"access_token_web": true, "refresh_token_web": true}
	cases := []struct {
		name, extra string
		rejected    bool
	}{
		{"partitioned", "tracker=x; Path=/; Secure; SameSite=None; Partitioned", false},
		{"non-standard value", `weird="a"b"; Path=/`, false},
		{"not a cookie", "not a cookie", true},
		{"not a cookie with attributes", "not a cookie; Path=/", true},
		{"empty name", "=x; Path=/", true},
		{"partitioned credential", "refresh_token_web=r1; Path=/; Secure; Partitioned", true},
		{"non-standard credential", `refresh_token_web="r"1"; Path=/`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cookies, rejected := parseSetCookiesPartial([]string{good, tc.extra}, credentials)
			if rejected != tc.rejected {
				t.Fatalf("rejected = %v, want %v", rejected, tc.rejected)
			}
			if len(cookies) != 1 || cookies[0].Name != "access_token_web" {
				t.Fatalf("got %#v, want only access_token_web", cookies)
			}
		})
	}
}

// Unsupported cookies arrive on renewal, on managed requests and on captures
// from an external client. Each path must keep the session ready when the
// cookie is unrelated, and stop it when a credential replacement was lost.
func TestUnsupportedCookiesInResponses(t *testing.T) {
	const (
		tracker = "tracker=x; Path=/; Secure; SameSite=None; Partitioned"
		weird   = `weird="a"b"; Path=/`
		lostSID = "sid=new; Path=/; Secure; Partitioned"
	)
	cases := []struct {
		name      string
		protected []string
		renewal   []string
		resource  []string
		// Expected problem codes; empty means the session stays ready.
		renewalCode, resourceCode string
	}{
		{"unrelated, protected adapter", []string{"sid"},
			[]string{"sid=new; Path=/", tracker, weird}, []string{"seen=1; Path=/", tracker, weird}, "", ""},
		{"unrelated, no protected cookies", nil,
			[]string{"sid=new; Path=/", tracker, weird}, []string{"seen=1; Path=/", tracker, weird}, "", ""},
		// Resource responses never set protected cookies, whatever their form.
		{"lost credential, protected adapter", []string{"sid"},
			[]string{lostSID}, []string{lostSID}, "protocol_error", ""},
		{"lost credential, no protected cookies", nil,
			[]string{lostSID}, []string{lostSID}, "protocol_error", "renewal_uncertain"},
	}
	for _, tc := range cases {
		for _, path := range []string{"renewal", "request", "capture"} {
			t.Run(tc.name+"/"+path, func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					lines := tc.resource
					if r.URL.Path == "/refresh" {
						lines = tc.renewal
					}
					for _, line := range lines {
						w.Header().Add("Set-Cookie", line)
					}
					_, _ = w.Write([]byte(`{"ok":true}`))
				}))
				defer server.Close()
				p := cookieProvider(server.URL)
				p.ProtectedCookies = tc.protected
				// A success field is renewal evidence by itself, so only the
				// parser can notice that the credential replacement was lost.
				p.Response = ResponseMapping{Success: "/ok"}
				m, v, _ := managerFor(t, p)
				if _, err := m.Import("alice", Import{Provider: "test", CookieOrigin: server.URL, CookieHeader: "sid=old"}); err != nil {
					t.Fatal(err)
				}
				e, _ := m.get("alice")
				e.state.NextRefresh = time.Now().Add(time.Hour)

				var err error
				code, wantCookie := tc.resourceCode, "sid=old"
				switch path {
				case "renewal":
					code = tc.renewalCode
					if code == "" {
						wantCookie = "sid=new"
					}
					_, err = m.Refresh("alice")
				case "request":
					_, err = m.Request("alice", RequestInput{URL: server.URL})
				case "capture":
					_, err = m.Capture("alice", server.URL, tc.resource)
				}
				if code != "" {
					wantCode(t, err, code)
					_, err = m.Headers("alice", server.URL)
					wantCode(t, err, code)
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				states, err := v.LoadAll()
				if err != nil || len(states) != 1 || states[0].Status != "ready" {
					t.Fatalf("session did not stay ready: %#v %v", states, err)
				}
				h, err := m.Headers("alice", server.URL)
				if err != nil {
					t.Fatal(err)
				}
				if got := h.Headers["Cookie"]; !strings.Contains(got, wantCookie) || strings.Contains(got, "tracker") || strings.Contains(got, "weird") {
					t.Fatalf("Cookie = %q, want %s without skipped cookies", got, wantCookie)
				}
			})
		}
	}
}
