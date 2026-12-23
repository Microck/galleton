// Package client is Galleton's dependency-free Go client. It talks to a local
// daemon; it does not retain or return the provider's refresh credentials.
package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Microck/galleton/cookiefile"
)

type Client struct {
	mu    sync.Mutex // guards base and token, which change if the daemon restarts
	base  string
	token string
	http  *http.Client
	// Set by Open: how to reach the daemon again after it stopped or moved.
	dir string
	up  func(context.Context) (url, token string, err error)
}
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	RetryAt string `json:"retry_at,omitempty"`
	Status  int    `json:"-"`
}

func (e *Error) Error() string { return "galleton: " + e.Code + ": " + e.Message }

type Metadata struct {
	ID              string    `json:"id"`
	Provider        string    `json:"provider"`
	Status          string    `json:"status"`
	Revision        uint64    `json:"revision"`
	CreatedAt       time.Time `json:"created_at"`
	LastRefresh     time.Time `json:"last_refresh"`
	NextRefresh     time.Time `json:"next_refresh"`
	AccessExpiresAt time.Time `json:"access_expires_at"`
	CookieCount     int       `json:"cookie_count"`
	Error           *Error    `json:"error,omitempty"`
}
type Credentials struct {
	Provider         string              `json:"provider"`
	CookieOrigin     string              `json:"cookie_origin,omitempty"`
	CookieHeader     string              `json:"cookie_header,omitempty"`
	SetCookies       []string            `json:"set_cookies,omitempty"`
	Cookies          []cookiefile.Cookie `json:"cookies,omitempty"`
	AccessToken      string              `json:"access_token,omitempty"`
	RefreshToken     string              `json:"refresh_token,omitempty"`
	AccessExpiresAt  *time.Time          `json:"access_expires_at,omitempty"`
	Secrets          map[string]string   `json:"secrets,omitempty"`
	Replace          bool                `json:"replace,omitempty"`
	ExpectedRevision *uint64             `json:"expected_revision,omitempty"`
}

// Provider is the non-secret view of a configured provider.
type Provider struct {
	Name        string     `json:"name"`
	Kind        string     `json:"kind"`
	Origins     []string   `json:"origins"`
	Proxied     bool       `json:"proxied"`
	PausedUntil *time.Time `json:"paused_until,omitempty"`
}

// Pause is the state of a provider pause after setting or clearing it.
type Pause struct {
	Provider    string     `json:"provider"`
	PausedUntil *time.Time `json:"paused_until,omitempty"`
}
type Headers struct {
	Headers   map[string]string `json:"headers"`
	Revision  uint64            `json:"revision"`
	ExpiresAt time.Time         `json:"expires_at"`
}
type Response struct {
	Status   int
	Headers  http.Header
	Body     []byte
	Revision uint64
}

func (r Response) JSON(out any) error { return json.Unmarshal(r.Body, out) }
func New(baseURL, token string) (*Client, error) {
	if baseURL == "" {
		baseURL = "http://127.0.0.1:8766"
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return nil, errors.New("Galleton URL must be a plain loopback HTTP origin")
	}
	if !loopback(u) {
		return nil, errors.New("Galleton client only supports literal loopback addresses")
	}
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("a local API token is required")
	}
	return &Client{base: strings.TrimRight(baseURL, "/"), token: token, http: &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}
func loopback(u *url.URL) bool {
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}
func FromDir(baseURL, dir string) (*Client, error) {
	b, err := os.ReadFile(filepath.Join(dir, "api.token"))
	if err != nil {
		return nil, err
	}
	return New(baseURL, string(b))
}

// maxDaemonResponse covers a 64 MiB managed response in base64 plus headers.
const maxDaemonResponse = 128 << 20

func checkName(id, what string) error {
	if len(id) < 1 || len(id) > 64 {
		return errors.New("invalid " + what)
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return errors.New("invalid " + what)
		}
	}
	return nil
}
func idPath(id string) (string, error) {
	if err := checkName(id, "session ID"); err != nil {
		return "", err
	}
	return "/v1/sessions/" + id, nil
}

// Version is the version of the running daemon.
func (c *Client) Version(ctx context.Context) (string, error) {
	var out struct {
		Version string `json:"version"`
	}
	err := c.call(ctx, "GET", "/v1/health", nil, &out)
	return out.Version, err
}

// Register adds or updates a provider in the running daemon. Repeating it
// changes nothing. If saved sessions use the provider, another credential
// definition or proxy fails with provider_conflict unless replace is set.
func (c *Client) Register(ctx context.Context, provider ProviderConfig, replace bool) (Provider, error) {
	var out Provider
	var named struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(provider, &named); err != nil {
		return out, errors.New("invalid provider JSON")
	}
	if err := checkName(named.Name, "provider name"); err != nil {
		return out, err
	}
	err := c.call(ctx, "PUT", "/v1/providers/"+named.Name, map[string]any{"provider": provider, "replace": replace}, &out)
	return out, err
}

// Unregister removes a registered provider that no session uses.
func (c *Client) Unregister(ctx context.Context, provider string) error {
	if err := checkName(provider, "provider name"); err != nil {
		return err
	}
	return c.call(ctx, "DELETE", "/v1/providers/"+provider, nil, nil)
}

// Adoption lists the sessions that moved and those that stayed, with a reason:
// provider_not_registered, provider_differs, id_in_use or session_limit.
type Adoption struct {
	Adopted []string `json:"adopted"`
	Kept    []struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	} `json:"kept"`
}

// Adopt moves the sessions of another Galleton state directory into this
// daemon, without a new login. Register their provider first, and stop the
// daemon that uses the directory. Repeating an interrupted call finishes it.
func (c *Client) Adopt(ctx context.Context, dir string) (Adoption, error) {
	var out Adoption
	err := c.call(ctx, "POST", "/v1/adopt", map[string]string{"dir": dir}, &out)
	return out, err
}

// Providers lists configured providers without secrets or proxy URLs.
func (c *Client) Providers(ctx context.Context) ([]Provider, error) {
	var out struct {
		Providers []Provider `json:"providers"`
	}
	err := c.call(ctx, "GET", "/v1/providers", nil, &out)
	return out.Providers, err
}

// Pause stops managed requests and renewals for a provider for 1–86400
// seconds, for example after the application sees a bot-protection block.
// It only extends an existing pause.
func (c *Client) Pause(ctx context.Context, provider string, seconds int) (Pause, error) {
	var out Pause
	if err := checkName(provider, "provider name"); err != nil {
		return out, err
	}
	if seconds < 1 || seconds > 86400 {
		return out, errors.New("pause seconds must be 1-86400")
	}
	err := c.call(ctx, "POST", "/v1/providers/"+provider+"/pause", map[string]int{"seconds": seconds}, &out)
	return out, err
}

// Resume clears a provider pause.
func (c *Client) Resume(ctx context.Context, provider string) (Pause, error) {
	var out Pause
	if err := checkName(provider, "provider name"); err != nil {
		return out, err
	}
	err := c.call(ctx, "DELETE", "/v1/providers/"+provider+"/pause", nil, &out)
	return out, err
}
func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	var err error
	if in != nil {
		body, err = json.Marshal(in)
		if err != nil {
			return err
		}
	}
	if c.up != nil && c.moved() {
		if err := c.reopen(ctx); err != nil {
			return err
		}
	}
	resp, err := c.send(ctx, method, path, body)
	var dial *net.OpError
	if c.up != nil && errors.As(err, &dial) && dial.Op == "dial" {
		// The daemon crashed. Nothing was sent, so the call can be made again.
		if err := c.reopen(ctx); err != nil {
			return err
		}
		resp, err = c.send(ctx, method, path, body)
	}
	if err != nil {
		return errors.New("galleton daemon is unavailable or the local request timed out")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDaemonResponse+1))
	if err != nil {
		return &Error{Code: "daemon_unavailable", Message: "Galleton response was interrupted; the request may already have completed.", Status: resp.StatusCode}
	}
	if len(raw) > maxDaemonResponse {
		return &Error{Code: "invalid_response", Message: "Galleton response exceeds the 128 MiB limit.", Status: resp.StatusCode}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var envelope struct {
			Error Error `json:"error"`
		}
		if json.Unmarshal(raw, &envelope) != nil || envelope.Error.Code == "" {
			return fmt.Errorf("galleton returned HTTP %d", resp.StatusCode)
		}
		envelope.Error.Status = resp.StatusCode
		return &envelope.Error
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return &Error{Code: "invalid_response", Message: "Expected a JSON daemon response.", Status: resp.StatusCode}
		}
	}
	return nil
}

// moved reports whether the daemon stopped, as it does when idle, or listens
// elsewhere now. Another program may have its old port, and must not be sent
// the token.
func (c *Client) moved() bool {
	raw, err := os.ReadFile(filepath.Join(c.dir, "endpoint.json"))
	var published struct {
		URL string `json:"url"`
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return err != nil || json.Unmarshal(raw, &published) != nil || published.URL != c.base
}
func (c *Client) reopen(ctx context.Context) error {
	base, token, err := c.up(ctx)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.base, c.token = strings.TrimRight(base, "/"), strings.TrimSpace(token)
	return nil
}
func (c *Client) send(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	c.mu.Lock()
	base, token := c.base, c.token
	c.mu.Unlock()
	req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	return c.http.Do(req)
}
func (c *Client) Connect(ctx context.Context, id string, in Credentials) (Metadata, error) {
	var out Metadata
	p, err := idPath(id)
	if err == nil {
		err = c.call(ctx, "PUT", p, in, &out)
	}
	return out, err
}
func (c *Client) Status(ctx context.Context, id string) (Metadata, error) {
	var out Metadata
	p, err := idPath(id)
	if err == nil {
		err = c.call(ctx, "GET", p, nil, &out)
	}
	return out, err
}
func (c *Client) List(ctx context.Context) ([]Metadata, error) {
	var out struct {
		Sessions []Metadata `json:"sessions"`
	}
	err := c.call(ctx, "GET", "/v1/sessions", nil, &out)
	return out.Sessions, err
}
func (c *Client) Shutdown(ctx context.Context) error {
	return c.call(ctx, "POST", "/v1/shutdown", struct{}{}, nil)
}
func (c *Client) Refresh(ctx context.Context, id string) (Metadata, error) {
	var out Metadata
	p, err := idPath(id)
	if err == nil {
		err = c.call(ctx, "POST", p+"/refresh", struct{}{}, &out)
	}
	return out, err
}
func (c *Client) Headers(ctx context.Context, id, rawURL string) (Headers, error) {
	var out Headers
	p, err := idPath(id)
	if err == nil {
		err = c.call(ctx, "POST", p+"/headers", map[string]string{"url": rawURL}, &out)
	}
	return out, err
}
func (c *Client) Capture(ctx context.Context, id, rawURL string, setCookie []string) (Metadata, error) {
	var out Metadata
	p, err := idPath(id)
	if err == nil {
		err = c.call(ctx, "POST", p+"/cookies", map[string]any{"url": rawURL, "set_cookie": setCookie}, &out)
	}
	return out, err
}
func (c *Client) Forget(ctx context.Context, id string) error {
	p, err := idPath(id)
	if err != nil {
		return err
	}
	return c.call(ctx, "DELETE", p, nil, nil)
}
func (c *Client) Request(ctx context.Context, id, method, rawURL string, headers map[string]string, body []byte) (Response, error) {
	var wire struct {
		Status     int         `json:"status"`
		Headers    http.Header `json:"headers"`
		BodyBase64 string      `json:"body_base64"`
		Revision   uint64      `json:"revision"`
	}
	p, err := idPath(id)
	if err != nil {
		return Response{}, err
	}
	err = c.call(ctx, "POST", p+"/request", map[string]any{"url": rawURL, "method": method, "headers": headers, "body_base64": base64.StdEncoding.EncodeToString(body)}, &wire)
	if err != nil {
		return Response{}, err
	}
	data, err := base64.StdEncoding.DecodeString(wire.BodyBase64)
	return Response{wire.Status, wire.Headers, data, wire.Revision}, err
}
