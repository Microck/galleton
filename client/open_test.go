package client_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Microck/galleton/client"
)

// These tests run the real program, as the programs that share it do.

func build(t *testing.T, version string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "galleton-under-test")
	if runtime.GOOS == "windows" {
		path += ".exe"
	}
	out, err := exec.Command("go", "build", "-ldflags", "-X github.com/Microck/galleton/internal/core.Version="+version, "-o", path, "../cmd/galleton").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return path
}

// stateDir stops the daemon when the test ends, whatever happened.
func stateDir(t *testing.T, program string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	t.Cleanup(func() {
		_ = exec.Command(program, "shutdown", "--dir", dir).Run()
		stopped(t, program, dir)
	})
	return dir
}
func stopped(t *testing.T, program, dir string) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if out, _ := exec.Command(program, "list", "--dir", dir).CombinedOutput(); strings.Contains(string(out), "is not running") {
			return
		}
	}
	t.Error("the daemon did not stop")
}

func site(t *testing.T, name string) (string, client.ProviderConfig) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/renew" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: name + "-renewed", Path: "/"})
		}
		_, _ = w.Write([]byte(r.Header.Get("Cookie")))
	}))
	t.Cleanup(server.Close)
	raw, _ := json.Marshal(map[string]any{"name": name, "kind": "http", "origins": []string{server.URL}, "refresh_url": server.URL + "/renew", "refresh_method": "GET",
		"response": map[string]any{"require_set_cookie": true}, "refresh_interval_seconds": 3600, "allow_http_loopback": true})
	return server.URL, raw
}

func TestProgramsShareOneDaemon(t *testing.T) {
	ctx := context.Background()
	program := build(t, "0.2.0")
	dir := stateDir(t, program)
	names := []string{"shop", "farm", "voice", "market"}
	var all sync.WaitGroup
	addresses := make([]string, len(names))
	for i, name := range names {
		origin, provider := site(t, name)
		all.Add(1)
		go func() {
			defer all.Done()
			c, err := client.Open(ctx, client.Options{Dir: dir, Executable: program, Providers: []client.ProviderConfig{provider}})
			if err != nil {
				t.Error(name, err)
				return
			}
			if _, err := c.Connect(ctx, name, client.Credentials{Provider: name, CookieOrigin: origin, CookieHeader: "sid=first"}); err != nil {
				t.Error(name, err)
				return
			}
			if _, err := c.Refresh(ctx, name); err != nil {
				t.Error(name, err)
			}
			if r, err := c.Request(ctx, name, "GET", origin+"/me", nil, nil); err != nil || string(r.Body) != "sid="+name+"-renewed" {
				t.Error(name, err, string(r.Body))
			}
			raw, _ := os.ReadFile(filepath.Join(dir, "endpoint.json"))
			addresses[i] = string(raw)
		}()
	}
	all.Wait()
	for _, a := range addresses {
		if a == "" || a != addresses[0] {
			t.Fatalf("more than one daemon: %q", addresses)
		}
	}
	c, err := client.Open(ctx, client.Options{Dir: dir})
	if err != nil {
		t.Fatal("the installed copy is not used:", err)
	}
	if sessions, err := c.List(ctx); err != nil || len(sessions) != len(names) {
		t.Fatalf("%d sessions, %v", len(sessions), err)
	}
}

func TestNewestVersionWinsAndSessionsStay(t *testing.T) {
	ctx := context.Background()
	older, newer := build(t, "0.2.0"), build(t, "0.10.0")
	dir := stateDir(t, newer)
	origin, provider := site(t, "shop")
	open := func(program, minimum string) *client.Client {
		t.Helper()
		c, err := client.Open(ctx, client.Options{Dir: dir, Executable: program, Release: client.Release{Version: minimum}, Providers: []client.ProviderConfig{provider}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := open(older, "0.2.0")
	if _, err := first.Connect(ctx, "alice", client.Credentials{Provider: "shop", CookieOrigin: origin, CookieHeader: "sid=first"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*client.Client{open(newer, "0.10.0"), open(older, "0.2.0"), first} {
		if version, err := c.Version(ctx); err != nil || version != "0.10.0" {
			t.Fatalf("version %s, %v", version, err)
		}
		if s, err := c.Status(ctx, "alice"); err != nil || s.Status != "ready" {
			t.Fatalf("session lost: %+v %v", s, err)
		}
	}
}

func TestDaemonStopsWhenIdleAndComesBack(t *testing.T) {
	ctx := context.Background()
	program := build(t, "0.2.0")
	dir := stateDir(t, program)
	if out, err := exec.Command(program, "up", "--dir", dir, "--idle-timeout", "2s").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	c, err := client.Open(ctx, client.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 6; i++ { // Calls keep it alive past its limit.
		time.Sleep(500 * time.Millisecond)
		if _, err := os.Stat(filepath.Join(dir, "endpoint.json")); err != nil {
			t.Fatal("stopped while in use")
		}
		if _, err := c.List(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, "endpoint.json")); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("still running")
		}
	}
	if _, err := c.List(ctx); err != nil {
		t.Fatal("the client did not start it again:", err)
	}
}

// A daemon that a person runs has its own configuration, which up does not know.
func TestDaemonRunByHandIsNotReplaced(t *testing.T) {
	ctx := context.Background()
	older, newer := build(t, "0.2.0"), build(t, "0.3.0")
	dir := stateDir(t, newer)
	origin, provider := site(t, "shop")
	config := filepath.Join(t.TempDir(), "providers.json")
	if err := os.WriteFile(config, []byte(`{"providers":[`+string(provider)+`]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(older, "init", "--dir", dir).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	daemon := exec.Command(older, "serve", "--dir", dir, "--config", config, "--listen", "127.0.0.1:0")
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(dir, "endpoint.json")); err == nil {
			break
		}
	}
	c, err := client.Open(ctx, client.Options{Dir: dir, Executable: older})
	if err != nil {
		t.Fatal("the running daemon is not used:", err)
	}
	if _, err := c.Connect(ctx, "alice", client.Credentials{Provider: "shop", CookieOrigin: origin, CookieHeader: "sid=first"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Open(ctx, client.Options{Dir: dir, Executable: newer}); err == nil || !strings.Contains(err.Error(), "by hand") {
		t.Fatalf("unexpected answer: %v", err)
	}
	if err := c.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	_ = daemon.Wait()

	// Started without that configuration, the session is refused but not lost.
	if c, err = client.Open(ctx, client.Options{Dir: dir, Executable: newer}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Headers(ctx, "alice", origin); err == nil {
		t.Fatal("a session without its provider was served")
	}
	if _, err := c.Register(ctx, provider, false); err != nil {
		t.Fatal(err)
	}
	if h, err := c.Headers(ctx, "alice", origin); err != nil || h.Headers["Cookie"] == "" {
		t.Fatalf("session lost: %v %v", h, err)
	}
}

// After a crash the published port may belong to another user's program.
func TestTokenIsNotSentToAStalePort(t *testing.T) {
	program := build(t, "0.2.0")
	dir := stateDir(t, program)
	asked := false
	stranger := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer stranger.Close()
	if out, err := exec.Command(program, "init", "--dir", dir).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, "endpoint.json"), []byte(`{"url":"`+stranger.URL+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(program, "list", "--dir", dir).CombinedOutput(); err == nil || !strings.Contains(string(out), "is not running") {
		t.Fatalf("unexpected answer: %s", out)
	}
	if _, err := client.Open(context.Background(), client.Options{Dir: dir, Executable: program}); err != nil {
		t.Fatal(err)
	}
	if asked {
		t.Fatal("the token was sent to another program")
	}
}

func TestDownloadIsVerified(t *testing.T) {
	ctx := context.Background()
	program := build(t, "0.2.0")
	raw, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	downloads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { downloads++; _, _ = w.Write(raw) }))
	defer server.Close()
	release := func(sum string) client.Release {
		return client.Release{Version: "0.2.0", Files: map[string]client.ReleaseFile{runtime.GOOS + "-" + runtime.GOARCH: {URL: server.URL, SHA256: sum}}}
	}
	dir := stateDir(t, program)
	if _, err := client.Open(ctx, client.Options{Dir: dir, Release: release(strings.Repeat("0", 64))}); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("unverified download accepted: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("something was installed")
	}
	sum := sha256.Sum256(raw)
	for range 2 {
		if _, err := client.Open(ctx, client.Options{Dir: dir, Release: release(hex.EncodeToString(sum[:]))}); err != nil {
			t.Fatal(err)
		}
	}
	if downloads != 2 {
		t.Fatalf("%d downloads; the installed copy should be used", downloads)
	}
}

// A process that starts while another goroutine writes the download inherits the
// open file, and Linux refuses to run a file that is open for writing.
func TestDownloadRunsWhileOtherProgramsStart(t *testing.T) {
	ctx := context.Background()
	program := build(t, "0.2.0")
	raw, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }))
	defer server.Close()
	sum := sha256.Sum256(raw)
	release := client.Release{Version: "0.2.0", Files: map[string]client.ReleaseFile{runtime.GOOS + "-" + runtime.GOARCH: {URL: server.URL, SHA256: hex.EncodeToString(sum[:])}}}
	dir := stateDir(t, program)
	stop := make(chan struct{})
	var starting sync.WaitGroup
	for range 4 {
		starting.Add(1)
		go func() {
			defer starting.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = exec.Command(program, "version").Run()
				}
			}
		}()
	}
	defer starting.Wait()
	defer close(stop)
	for range 10 {
		if _, err := client.Open(ctx, client.Options{Dir: dir, Release: release}); err != nil {
			t.Fatal(err)
		}
		// Without the installed copy, the next Open downloads again.
		if err := os.RemoveAll(filepath.Join(dir, "bin")); err != nil && runtime.GOOS != "windows" {
			t.Fatal(err)
		}
	}
}
