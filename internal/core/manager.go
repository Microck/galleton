package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Microck/galleton/cookiefile"
)

type entry struct {
	mu        sync.Mutex
	state     *State
	dirty     bool // A rotated credential is in memory but not durably acknowledged.
	deleted   bool
	completed time.Time
	snapshot  atomic.Pointer[Metadata]
}
type Manager struct {
	mu        sync.RWMutex
	entries   map[string]*entry
	providers map[string]*Provider
	vault     *Vault
	stopping  atomic.Bool
	pauseMu   sync.Mutex // serializes pause changes and their persistence

	providersMu sync.RWMutex // guards the providers map; a *Provider never changes
	registerMu  sync.Mutex   // serializes registrations and their persistence
	configured  map[string]bool
	registered  map[string]json.RawMessage
}

func NewManager(v *Vault, c Config) (*Manager, error) {
	providers, err := compileProviders(c)
	if err != nil {
		return nil, err
	}
	m := &Manager{entries: map[string]*entry{}, providers: providers, vault: v, configured: map[string]bool{}, registered: map[string]json.RawMessage{}}
	for name := range providers {
		m.configured[name] = true
	}
	if err := m.loadRegistrations(); err != nil {
		return nil, err
	}
	states, err := v.LoadAll()
	if err != nil {
		return nil, err
	}
	pauses, err := v.LoadPauses()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	normalized := false
	for name, until := range pauses {
		// Pauses of removed providers lapse. A clock moved backwards cannot
		// stretch a pause past its maximum length.
		p := providers[name]
		if p == nil || !until.After(now) {
			normalized = true
			continue
		}
		if limit := now.Add(maxPause); until.After(limit) {
			until = limit
			normalized = true
		}
		p.gate.pause(until)
	}
	// Save the bounded set, so restarts cannot keep re-clamping a far-future
	// deadline to a fresh 24 hours.
	if normalized {
		if err := m.savePauses(); err != nil {
			return nil, err
		}
	}
	for _, s := range states {
		changed := interrupted(s)
		// Without its provider a session is only unusable for now, and ensure
		// refuses it: a program may still register the provider, or the daemon
		// may have been started without its usual configuration file.
		if p := providers[s.Provider]; p != nil && s.ConfigHash != p.hash {
			stopForConfiguration(s)
			changed = true
		}
		if changed {
			if err = v.Save(s); err != nil {
				return nil, err
			}
		}
		e := &entry{state: s}
		e.publish()
		m.entries[s.ID] = e
	}
	return m, nil
}

// interrupted stops a session whose last credential-bearing call has no known
// outcome, because the process ended before recording one.
func interrupted(s *State) bool {
	if !s.PendingRefresh && !s.PendingRequest {
		return false
	}
	s.PendingRefresh = false
	s.PendingRequest = false
	s.Status = "uncertain"
	s.LastError = problem(409, "renewal_uncertain", "The process stopped during a credential-bearing operation; automatic replay is paused.")
	boundTerminalState(s)
	return true
}
func stopForConfiguration(s *State) {
	s.Status = "configuration_error"
	s.LastError = problem(409, "configuration_error", "Provider configuration changed; reconnect explicitly before using it.")
	boundTerminalState(s)
}
func cloneState(s *State) *State {
	n := *s
	n.Cookies = append([]StoredCookie(nil), s.Cookies...)
	n.Secrets = map[string]string{}
	for k, v := range s.Secrets {
		n.Secrets[k] = v
	}
	return &n
}
func stateFitsVault(s *State) bool {
	probe := cloneState(s)
	// commit replaces UpdatedAt. Measure with the longest UTC RFC3339Nano form
	// so a candidate accepted here cannot grow past the vault limit afterward.
	probe.UpdatedAt = time.Date(2000, 1, 1, 0, 0, 0, 999999999, time.UTC)
	// Reserve room for the pre-send checkpoints written by ensure and Request.
	probe.PendingRefresh = true
	probe.PendingRequest = true
	if len(probe.Status) < len("refreshing") {
		probe.Status = "refreshing"
	}
	raw, err := json.Marshal(probe)
	return err == nil && len(raw) <= 1<<20
}
func boundTerminalState(s *State) {
	if stateFitsVault(s) {
		return
	}
	s.AccessToken = ""
	s.RefreshToken = ""
	s.AccessExpiresAt = time.Time{}
	s.Secrets = map[string]string{}
	s.Cookies = nil
	s.NextRefresh = time.Time{}
}
func (m *Manager) get(id string) (*entry, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	m.mu.RLock()
	e := m.entries[id]
	m.mu.RUnlock()
	if e == nil {
		return nil, problem(404, "not_found", "Session not found.")
	}
	return e, nil
}
func (m *Manager) allEntries() []*entry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Collect(maps.Values(m.entries))
}
func (m *Manager) commit(e *entry, next *State) error {
	next.UpdatedAt = time.Now().UTC()
	e.state = next
	e.dirty = true
	if err := m.vault.Save(next); err != nil {
		e.publish()
		return storageProblem()
	}
	e.dirty = false
	e.publish()
	return nil
}
func (m *Manager) flush(e *entry) error {
	if e.deleted {
		return problem(404, "not_found", "Session not found.")
	}
	if !e.dirty {
		return nil
	}
	if err := m.vault.Save(e.state); err != nil {
		return storageProblem()
	}
	e.dirty = false
	e.publish()
	return nil
}
func metadataOf(e *entry) Metadata {
	meta := e.state.metadata()
	if e.dirty {
		meta.Status = "storage_error"
		meta.Error = storageProblem()
	}
	return meta
}
func (e *entry) publish() {
	if e.deleted {
		e.snapshot.Store(nil)
		return
	}
	meta := metadataOf(e)
	e.snapshot.Store(&meta)
}

func (m *Manager) Import(id string, in Import) (Metadata, error) {
	if m.stopping.Load() {
		return Metadata{}, problem(503, "shutting_down", "The daemon is shutting down.")
	}
	if err := checkID(id); err != nil {
		return Metadata{}, err
	}
	p := m.provider(in.Provider)
	if p == nil {
		return Metadata{}, invalid("Unknown provider.")
	}
	if len(in.AccessToken) > 64<<10 || len(in.RefreshToken) > 64<<10 || len(in.CookieHeader) > 128<<10 || len(in.Secrets) > 32 || len(in.Cookies) > cookiefile.MaxCookies {
		return Metadata{}, invalid("Credentials exceed size limits.")
	}
	if !validHeader("Authorization", in.AccessToken) || !validHeader("Authorization", in.RefreshToken) {
		return Metadata{}, invalid("Token contains invalid header characters.")
	}
	if p.Kind == "oauth2" && in.RefreshToken == "" {
		return Metadata{}, invalid("An OAuth refresh_token is required; an access token alone is not renewable.")
	}
	now := time.Now().UTC()
	s := &State{ID: id, Provider: p.Name, ConfigHash: p.hash, Status: "ready", CreatedAt: now, UpdatedAt: now, NextRefresh: now, AccessToken: in.AccessToken, RefreshToken: in.RefreshToken, AccessExpiresAt: in.AccessExpiresAt, Secrets: map[string]string{}}
	if p.Kind == "static" {
		s.NextRefresh = time.Time{}
	}
	for k, v := range in.Secrets {
		if checkID(k) != nil || len(v) > 64<<10 {
			return Metadata{}, invalid("Invalid secret name or size.")
		}
		s.Secrets[k] = v
	}
	var origin *url.URL
	if in.CookieOrigin != "" || in.CookieHeader != "" || len(in.SetCookies) > 0 {
		u, err := p.allowed(in.CookieOrigin)
		if err != nil {
			return Metadata{}, err
		}
		origin = u
	}
	// Order of precedence: Cookie header, then Set-Cookie values, then
	// structured cookies. Later values replace earlier ones.
	var header []ImportCookie
	if in.CookieHeader != "" {
		parsed, err := http.ParseCookie(in.CookieHeader)
		if err != nil {
			return Metadata{}, invalid("Invalid Cookie header.")
		}
		// A bare Cookie header has no scope; it is host-only on cookie_origin,
		// or scoped to the adapter's cookie_domain when the origin is inside it.
		for _, c := range parsed {
			header = append(header, ImportCookie{Name: c.Name, Value: c.Value, Path: "/", Secure: origin.Scheme == "https"})
		}
	}
	structured := in.Cookies
	skipped := 0
	if len(header) > 0 {
		var err error
		if s.Cookies, _, err = importCookies(p, s.Cookies, origin, header, now); err != nil {
			return Metadata{}, err
		}
	}
	if len(in.SetCookies) > 0 {
		parsed, err := parseSetCookies(in.SetCookies)
		if err != nil {
			return Metadata{}, err
		}
		var accepted int
		s.Cookies, accepted, _, err = updateCookiesIn(s.Cookies, origin, parsed, now, p.cookieDomain)
		if err != nil {
			return Metadata{}, err
		}
		if accepted < len(parsed) {
			return Metadata{}, invalid("One or more cookies are not valid for cookie_origin.")
		}
	}
	if len(structured) > 0 {
		var err error
		if s.Cookies, skipped, err = importCookies(p, s.Cookies, origin, structured, now); err != nil {
			return Metadata{}, err
		}
	}
	if s.AccessToken == "" && s.RefreshToken == "" && len(s.Cookies) == 0 && len(s.Secrets) == 0 {
		if skipped > 0 {
			return Metadata{}, invalid("None of the supplied cookies belong to this provider's origins.")
		}
		return Metadata{}, invalid("No usable credentials were supplied.")
	}
	if !in.Replace && in.ExpectedRevision == nil {
		revision, err := m.vault.nextRevision(0)
		if err != nil {
			return Metadata{}, storageProblem()
		}
		s.Revision = revision
		if !stateFitsVault(s) {
			return Metadata{}, invalid("Combined imported credentials exceed the 1 MiB state limit.")
		}
	}
	m.mu.Lock()
	if old := m.entries[id]; old != nil {
		m.mu.Unlock()
		if !in.Replace {
			return Metadata{}, problem(409, "already_exists", "Session exists; reconnect with replace=true and expected_revision.")
		}
		old.mu.Lock()
		defer old.mu.Unlock()
		m.mu.RLock()
		current := m.entries[id] == old && !old.deleted
		m.mu.RUnlock()
		if !current || in.ExpectedRevision == nil || *in.ExpectedRevision != old.state.Revision {
			return Metadata{}, problem(409, "revision_conflict", "Reconnect requires the current expected_revision; inspect status before retrying.")
		}
		if m.stopping.Load() {
			return Metadata{}, problem(503, "shutting_down", "The daemon is shutting down.")
		}
		revision, err := m.vault.nextRevision(old.state.Revision)
		if err != nil {
			return Metadata{}, storageProblem()
		}
		s.Revision = revision
		if !stateFitsVault(s) {
			return Metadata{}, invalid("Combined imported credentials exceed the 1 MiB state limit.")
		}
		if err := m.commit(old, s); err != nil {
			return Metadata{}, err
		}
		return metadataOf(old), nil
	}
	if in.Replace || in.ExpectedRevision != nil {
		m.mu.Unlock()
		return Metadata{}, problem(409, "revision_conflict", "The session to reconnect no longer exists.")
	}
	if m.stopping.Load() {
		m.mu.Unlock()
		return Metadata{}, problem(503, "shutting_down", "The daemon is shutting down.")
	}
	if len(m.entries) >= 1024 {
		m.mu.Unlock()
		return Metadata{}, invalid("The local session limit was reached.")
	}
	e := &entry{state: s}
	e.mu.Lock()
	defer e.mu.Unlock()
	m.entries[id] = e
	m.mu.Unlock()
	if err := m.commit(e, s); err != nil {
		return Metadata{}, err
	}
	return metadataOf(e), nil
}
func (m *Manager) Status(id string) (Metadata, error) {
	e, err := m.get(id)
	if err != nil {
		return Metadata{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.deleted {
		return Metadata{}, problem(404, "not_found", "Session not found.")
	}
	return metadataOf(e), nil
}
func (m *Manager) List() []Metadata {
	entries := m.allEntries()
	out := []Metadata{}
	for _, e := range entries {
		if snapshot := e.snapshot.Load(); snapshot != nil {
			out = append(out, *snapshot)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
func (m *Manager) Forget(id string) error {
	e, err := m.get(id)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	m.mu.RLock()
	current := m.entries[id] == e && !e.deleted
	m.mu.RUnlock()
	if !current {
		return problem(404, "not_found", "Session not found.")
	}
	if err := m.vault.Delete(id); err != nil {
		return storageProblem()
	}
	e.deleted = true
	e.publish()
	m.mu.Lock()
	delete(m.entries, id)
	m.mu.Unlock()
	return nil
}

func nextRefresh(s *State, p *Provider, now time.Time) time.Time {
	return nextRefreshAfterRenewal(s, nil, p, now)
}

func nextRefreshAfterRenewal(s, before *State, p *Provider, now time.Time) time.Time {
	if p.Kind == "static" {
		return time.Time{}
	}
	next := now.Add(time.Duration(p.RefreshIntervalSeconds) * time.Second)
	consider := func(exp time.Time, unchanged bool) {
		if unchanged || exp.IsZero() || !exp.After(now) {
			return
		}
		margin := time.Duration(p.RefreshBeforeSeconds) * time.Second
		if lifetime := exp.Sub(now); margin > lifetime/2 {
			margin = lifetime / 2
		}
		target := exp.Add(-margin)
		if target.Before(next) {
			next = target
		}
	}
	consider(s.AccessExpiresAt, before != nil && s.AccessExpiresAt.Equal(before.AccessExpiresAt))
	previousCookies := map[string]time.Time{}
	if before != nil {
		for _, c := range before.Cookies {
			key := c.Origin + "\x00" + c.Cookie.Name + "\x00" + c.Cookie.Path
			previousCookies[key] = c.Cookie.Expires
		}
	}
	for _, c := range s.Cookies {
		key := c.Origin + "\x00" + c.Cookie.Name + "\x00" + c.Cookie.Path
		previous, existed := previousCookies[key]
		consider(c.Cookie.Expires, existed && c.Cookie.Expires.Equal(previous))
	}
	if next.Before(now.Add(100 * time.Millisecond)) {
		next = now.Add(100 * time.Millisecond)
	}
	return next
}
func backoff(failures int) time.Duration {
	if failures > 9 {
		failures = 9
	}
	if failures < 1 {
		failures = 1
	}
	base := time.Second * time.Duration(1<<failures)
	var b [8]byte
	_, _ = rand.Read(b[:])
	jitter := time.Duration(binary.LittleEndian.Uint64(b[:]) % uint64(base/2+1))
	return base + jitter
}

// credentialsUsable reports whether a deferred renewal can still serve the
// current access token or at least one unexpired cookie.
func credentialsUsable(s *State, now time.Time) bool {
	if s.AccessToken != "" && (s.AccessExpiresAt.IsZero() || now.Before(s.AccessExpiresAt)) {
		return true
	}
	for _, cookie := range s.Cookies {
		if cookie.Cookie.Expires.IsZero() || now.Before(cookie.Cookie.Expires) {
			return true
		}
	}
	return false
}

// ensure renews when needed. started is when the calling API operation began
// (zero for the scheduler); its budget bounds pacing waits and upstream time.
func (m *Manager) ensure(e *entry, force bool, started time.Time) error {
	if m.stopping.Load() {
		return problem(503, "shutting_down", "The daemon is shutting down; no new renewal was started.")
	}
	if err := m.flush(e); err != nil {
		return err
	}
	if err := terminal(e.state); err != nil {
		return err
	}
	now := time.Now().UTC()
	s := e.state
	// Checked before any stored credential is served: a provider can change
	// while the daemon runs.
	p := m.provider(s.Provider)
	if p == nil || s.ConfigHash != p.hash {
		return problem(409, "configuration_error", "Provider configuration does not match the imported session.")
	}
	if p.Kind == "static" {
		if force {
			return problem(409, "reauth_required", "This provider only stores credentials; they cannot be renewed. Reconnect the session.")
		}
		return nil
	}
	stillValid := s.AccessExpiresAt.IsZero() || now.Before(s.AccessExpiresAt)
	if s.Status == "retry_wait" && now.Before(s.NextRefresh) {
		if !force && credentialsUsable(s, now) {
			return nil
		}
		p := problem(503, "retry_later", "Renewal is waiting for its retry deadline.")
		p.RetryAt = s.NextRefresh
		return p
	}
	if !force && s.Status == "ready" && now.Before(s.NextRefresh) && stillValid {
		return nil
	}
	if started.IsZero() {
		started = time.Now()
	}
	b := p.newBudget(started)
	// A client-set pause or the provider's minimum interval defers renewal
	// before anything is journaled or sent. Current credentials stay in use.
	if wait := p.reserve(b); wait != nil {
		if !force && credentialsUsable(s, now) {
			return nil
		}
		return wait
	}
	// Build before journaling so missing credentials or bad templates don't create
	// an ambiguous network outcome. Client disconnects cannot interrupt persistence.
	// performRefresh starts the upstream timeout once the call is admitted.
	req, err := makeRefreshRequest(context.Background(), s, p)
	if err != nil {
		p.release()
		n := cloneState(s)
		n.Status = "configuration_error"
		n.LastError = problem(409, "configuration_error", "Missing refresh credentials or invalid adapter template.")
		boundTerminalState(n)
		if err := m.commit(e, n); err != nil {
			return err
		}
		return n.LastError
	}
	pending := cloneState(s)
	pending.PendingRefresh = true
	pending.Status = "refreshing"
	if err = m.vault.Save(pending); err != nil {
		p.release()
		return storageProblem()
	} // No request was sent.
	e.state = pending
	e.publish()
	if wait := p.dispatch(b); wait != nil {
		// Paused or crowded after the checkpoint: nothing was sent, so the
		// session returns to its previous state instead of gaining a retry
		// deadline that would outlive an early resume.
		if err := m.commit(e, cloneState(s)); err != nil {
			return err
		}
		if !force && credentialsUsable(s, now) {
			return nil
		}
		return wait
	}
	result := performRefresh(pending, p, p.renewal, req, b)
	pending.PendingRefresh = false
	pending.Revision++
	e.completed = time.Now().UTC()
	if result == nil {
		pending.Status = "ready"
		pending.Failures = 0
		pending.LastError = nil
		pending.LastRefresh = e.completed
		if !pending.AccessExpiresAt.IsZero() && !pending.AccessExpiresAt.After(e.completed) {
			pending.AccessToken = ""
			pending.AccessExpiresAt = time.Time{}
		}
		pending.NextRefresh = nextRefreshAfterRenewal(pending, s, p, e.completed)
	} else {
		pending.LastError = result
		pending.Failures++
		switch result.Code {
		case "retry_later", "upstream_blocked":
			pending.Status = "retry_wait"
			pending.NextRefresh = e.completed.Add(backoff(pending.Failures))
			if result.RetryAt.After(pending.NextRefresh) {
				pending.NextRefresh = result.RetryAt
			}
			result.RetryAt = pending.NextRefresh
			if result.Code == "upstream_blocked" && p.BlockPauseSeconds > 0 {
				// The other sessions share the address that was blocked. An
				// early resume leaves this session with its normal backoff. If
				// saving fails, the pause still holds until a restart.
				_, _ = m.Pause(p.Name, p.BlockPauseSeconds)
				if until, paused := p.gate.paused(e.completed); paused && until.After(result.RetryAt) {
					result.RetryAt = until
				}
			}
		case "reauth_required":
			pending.Status = "reauth_required"
		case "renewal_uncertain":
			pending.Status = "uncertain"
		case "configuration_error":
			pending.Status = "configuration_error"
		default:
			pending.Status = "protocol_error"
		}
	}
	if !stateFitsVault(pending) {
		return m.boundedUncertain(e, "Renewal produced credentials too large to persist; automatic credential reuse is paused.")
	}
	if err := m.commit(e, pending); err != nil {
		return err
	}
	if result != nil {
		return result
	}
	return nil
}
func (m *Manager) Refresh(id string) (Metadata, error) {
	started := time.Now()
	e, err := m.get(id)
	if err != nil {
		return Metadata{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err = m.ensure(e, !e.completed.After(started), started); err != nil {
		return Metadata{}, err
	}
	return metadataOf(e), nil
}

type HeadersResult struct {
	Headers   map[string]string `json:"headers"`
	Revision  uint64            `json:"revision"`
	ExpiresAt time.Time         `json:"expires_at,omitempty"`
}

// headersFor builds the authentication headers for an allowlisted URL.
func headersFor(s *State, uRaw string) (HeadersResult, error) {
	u, _, err := canonicalURL(uRaw)
	if err != nil {
		return HeadersResult{}, err
	}
	headers := map[string]string{}
	now := time.Now()
	var expires time.Time
	if s.AccessToken != "" && (s.AccessExpiresAt.IsZero() || now.Before(s.AccessExpiresAt)) {
		headers["Authorization"] = "Bearer " + s.AccessToken
		expires = s.AccessExpiresAt
	}
	if c := cookieHeaders(s.Cookies, u, now); c != "" {
		headers["Cookie"] = c
	}
	if len(headers) == 0 {
		return HeadersResult{}, problem(409, "no_credentials_for_origin", "This session has no usable headers for the requested origin.")
	}
	return HeadersResult{headers, s.Revision, expires}, nil
}

func retryWaitProblem(s *State, err error) error {
	if p := AsProblem(err); p.Code == "no_credentials_for_origin" &&
		s.Status == "retry_wait" && time.Now().UTC().Before(s.NextRefresh) {
		retry := problem(503, "retry_later", "Renewal is waiting for its retry deadline.")
		retry.RetryAt = s.NextRefresh
		return retry
	}
	return err
}
func (m *Manager) Headers(id, rawURL string) (HeadersResult, error) {
	e, err := m.get(id)
	if err != nil {
		return HeadersResult{}, err
	}
	started := time.Now() // the call's budget includes waiting for the session
	e.mu.Lock()
	defer e.mu.Unlock()
	p := m.provider(e.state.Provider)
	if p == nil {
		return HeadersResult{}, problem(409, "configuration_error", "Provider is unavailable.")
	}
	if _, err = p.allowed(rawURL); err != nil {
		return HeadersResult{}, err
	} // Check scope before any renewal.
	if err = m.ensure(e, false, started); err != nil {
		return HeadersResult{}, err
	}
	result, err := headersFor(e.state, rawURL)
	if err != nil {
		return HeadersResult{}, retryWaitProblem(e.state, err)
	}
	return result, nil
}
func (m *Manager) Capture(id, rawURL string, lines []string) (Metadata, error) {
	e, err := m.get(id)
	if err != nil {
		return Metadata{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err = m.flush(e); err != nil {
		return Metadata{}, err
	}
	if err := terminal(e.state); err != nil {
		return Metadata{}, err
	}
	p := m.provider(e.state.Provider)
	if p == nil || e.state.ConfigHash != p.hash {
		return Metadata{}, problem(409, "configuration_error", "Provider configuration does not match the imported session.")
	}
	u, err := p.allowed(rawURL)
	if err != nil {
		return Metadata{}, err
	}
	n := cloneState(e.state)
	cookies, rejected := parseResourceCookies(lines, n.Cookies, p.protected)
	accepted := 0
	if len(cookies) > 0 {
		n.Cookies, accepted, _, err = updateCookiesIn(n.Cookies, u, cookies, time.Now().UTC(), p.cookieDomain)
	}
	if err != nil {
		return Metadata{}, m.cookieCaptureFailure(e)
	}
	if rejected || accepted < len(cookies) {
		return Metadata{}, m.cookieCaptureFailureFrom(e, n)
	}
	n.Revision++
	if candidate := nextRefresh(n, p, time.Now().UTC()); n.Status != "retry_wait" && candidate.Before(n.NextRefresh) {
		n.NextRefresh = candidate
	}
	if !stateFitsVault(n) {
		return Metadata{}, m.cookieCaptureFailure(e)
	}
	if err = m.commit(e, n); err != nil {
		return Metadata{}, err
	}
	return metadataOf(e), nil
}

type RequestInput struct {
	URL        string            `json:"url"`
	Method     string            `json:"method,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	BodyBase64 string            `json:"body_base64,omitempty"`
}
type RequestResult struct {
	Status     int         `json:"status"`
	Headers    http.Header `json:"headers"`
	BodyBase64 string      `json:"body_base64"`
	Revision   uint64      `json:"revision"`
}

func (m *Manager) Request(id string, in RequestInput) (RequestResult, error) {
	e, err := m.get(id)
	if err != nil {
		return RequestResult{}, err
	}
	// The call's budget starts now, before waiting for the session, so a
	// request queued behind another one cannot outlive the client's deadline.
	started := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	p := m.provider(e.state.Provider)
	if p == nil {
		return RequestResult{}, problem(409, "configuration_error", "Provider is unavailable.")
	}
	u, err := p.allowed(in.URL)
	if err != nil {
		return RequestResult{}, err
	}
	method := strings.ToUpper(in.Method)
	if method == "" {
		method = "GET"
	}
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
	default:
		return RequestResult{}, invalid("Unsupported request method.")
	}
	if len(in.BodyBase64) > base64.StdEncoding.EncodedLen(int(p.maxRequest)) {
		return RequestResult{}, problem(413, "body_too_large", "Request body exceeds this adapter's managed request limit.")
	}
	body, err := base64.StdEncoding.DecodeString(in.BodyBase64)
	if err != nil {
		return RequestResult{}, invalid("Invalid base64 request body.")
	}
	if int64(len(body)) > p.maxRequest {
		return RequestResult{}, problem(413, "body_too_large", "Request body exceeds this adapter's managed request limit.")
	}
	headers := http.Header{}
	if len(in.Headers) > 64 {
		return RequestResult{}, invalid("Too many request headers.")
	}
	for k, v := range in.Headers {
		if forbiddenHeader(k) || strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Cookie") || !validHeader(k, v) {
			return RequestResult{}, invalid("Reserved or invalid request header.")
		}
		headers.Set(k, v)
	}
	if until, paused := p.gate.paused(time.Now().UTC()); paused {
		return RequestResult{}, pausedProblem(until)
	}
	// One budget covers a renewal and the request together, so the API call
	// cannot outlive the server's response deadline.
	b := p.newBudget(started)
	if err = m.ensure(e, false, started); err != nil {
		return RequestResult{}, err
	}
	auth, err := headersFor(e.state, u.String())
	if err != nil {
		return RequestResult{}, retryWaitProblem(e.state, err)
	}
	for k, v := range auth.Headers {
		headers.Set(k, v)
	}
	// The upstream timeout starts once the call is admitted, after pacing.
	req, err := http.NewRequestWithContext(context.Background(), method, u.String(), bytes.NewReader(body))
	if err != nil {
		return RequestResult{}, invalid("Invalid upstream request.")
	}
	if !p.KeepAlive {
		req.GetBody = nil
	}
	// With keep_alive, GetBody lets the transport resend a request only when
	// nothing was written to a stale pooled connection. Requests that were
	// written are never resent, except that Go may resend idempotent methods
	// (GET, HEAD, OPTIONS, or Idempotency-Key) after the server closed a
	// reused connection without responding.
	req.Header = headers
	var connected atomic.Bool
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { connected.Store(true) },
	}))
	if wait := p.reserve(b); wait != nil {
		return RequestResult{}, wait
	}
	// Persist before any credential can reach the upstream. A restart must
	// treat an unfinished request as ambiguous, just like an unfinished renewal.
	pending := cloneState(e.state)
	pending.PendingRequest = true
	if err := m.vault.Save(pending); err != nil {
		p.release()
		return RequestResult{}, storageProblem()
	}
	e.state = pending
	e.publish()
	if wait := p.dispatch(b); wait != nil {
		// Paused or crowded after the checkpoint: nothing was sent.
		n := cloneState(e.state)
		n.PendingRequest = false
		if err := m.commit(e, n); err != nil {
			return RequestResult{}, err
		}
		return RequestResult{}, wait
	}
	req, cancel := p.withDeadline(req, b)
	defer cancel()
	resp, err := p.resource.Do(req)
	if err != nil {
		if connected.Load() {
			return RequestResult{}, m.resourceRequestFailure(e)
		}
		n := cloneState(e.state)
		n.PendingRequest = false
		if err := m.commit(e, n); err != nil {
			return RequestResult{}, err
		}
		return RequestResult{}, problem(502, "upstream_request_failed", "The upstream response was not received. The resource request was not retried; its side effects may be unknown.")
	}
	defer resp.Body.Close()
	// Capture credentials and clear the checkpoint in the same durable write
	// before reading/returning an application response body.
	n := cloneState(e.state)
	n.PendingRequest = false
	if lines := resp.Header.Values("Set-Cookie"); len(lines) > 0 {
		cookies, rejected := parseResourceCookies(lines, n.Cookies, p.protected)
		accepted := 0
		if len(cookies) > 0 {
			n.Cookies, accepted, _, err = updateCookiesIn(n.Cookies, u, cookies, time.Now().UTC(), p.cookieDomain)
		}
		if err != nil {
			return RequestResult{}, m.cookieCaptureFailure(e)
		}
		if rejected || accepted < len(cookies) {
			return RequestResult{}, m.cookieCaptureFailureFrom(e, n)
		}
		n.Revision++
		if candidate := nextRefresh(n, p, time.Now().UTC()); n.Status != "retry_wait" && candidate.Before(n.NextRefresh) {
			n.NextRefresh = candidate
		}
		if !stateFitsVault(n) {
			return RequestResult{}, m.cookieCaptureFailure(e)
		}
	}
	if err = m.commit(e, n); err != nil {
		return RequestResult{}, problem(503, "storage_failure", "The upstream request was sent and a response was received, but credential persistence failed; do not retry the request automatically.")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, p.maxResponse+1))
	if err != nil {
		return RequestResult{}, problem(502, "upstream_request_failed", "Could not read the complete upstream response; request was not retried.")
	}
	if int64(len(raw)) > p.maxResponse {
		return RequestResult{}, problem(502, "response_too_large", "Upstream response exceeds this adapter's buffered response limit.")
	}
	outHeaders := http.Header{}
	for k, v := range resp.Header {
		if !forbiddenHeader(k) && !strings.EqualFold(k, "Set-Cookie") {
			outHeaders[k] = v
		}
	}
	return RequestResult{resp.StatusCode, outHeaders, base64.StdEncoding.EncodeToString(raw), e.state.Revision}, nil
}

// RunScheduler blocks until cancellation and until in-flight renewal writes are
// finished. Call it in a goroutine, and wait for it before closing the vault.
func (m *Manager) RunScheduler(ctx context.Context) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	defer wg.Wait()
	scan := func() {
		entries := m.allEntries()
		for _, e := range entries {
			if !e.mu.TryLock() {
				continue
			}
			due := !e.deleted && (e.dirty || ((e.state.Status == "ready" || e.state.Status == "retry_wait") && !e.state.NextRefresh.IsZero() && !time.Now().Before(e.state.NextRefresh) && !m.paused(e.state.Provider)))
			if !due {
				e.mu.Unlock()
				continue
			}
			select {
			case sem <- struct{}{}:
				wg.Add(1)
				go func(e *entry) {
					defer wg.Done()
					defer func() { <-sem; e.mu.Unlock() }()
					_ = m.ensure(e, false, time.Time{})
				}(e)
			default:
				e.mu.Unlock()
			}
		}
	}
	scan()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			scan()
		}
	}
}

func (m *Manager) paused(provider string) bool {
	p := m.provider(provider)
	if p == nil {
		return false
	}
	_, paused := p.gate.paused(time.Now().UTC())
	return paused
}

// ProviderInfo is the non-secret view of a provider. It never includes the
// proxy URL, which may carry credentials.
type ProviderInfo struct {
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	Origins     []string  `json:"origins"`
	Proxied     bool      `json:"proxied"`
	PausedUntil time.Time `json:"paused_until,omitempty"`
}

// ProviderPause reports a provider's pause after it was set or cleared.
type ProviderPause struct {
	Provider    string    `json:"provider"`
	PausedUntil time.Time `json:"paused_until,omitempty"`
}

func (p *Provider) info() ProviderInfo {
	info := ProviderInfo{Name: p.Name, Kind: p.Kind, Origins: p.Origins, Proxied: p.proxyURL != ""}
	if until, paused := p.gate.paused(time.Now().UTC()); paused {
		info.PausedUntil = until
	}
	return info
}

func (m *Manager) Providers() []ProviderInfo {
	out := []ProviderInfo{}
	for _, p := range m.providerList() {
		out = append(out, p.info())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Pause stops managed requests and renewals for a provider until the given
// number of seconds have passed. It only extends an existing pause. The pause
// is saved in the vault, so a daemon restart keeps it.
func (m *Manager) Pause(provider string, seconds int) (ProviderPause, error) {
	if err := checkID(provider); err != nil {
		return ProviderPause{}, err
	}
	p := m.provider(provider)
	if p == nil {
		return ProviderPause{}, problem(404, "not_found", "Provider not found.")
	}
	// Compare before converting: a huge count would overflow time.Duration.
	if seconds < 1 || seconds > int(maxPause/time.Second) {
		return ProviderPause{}, invalid("seconds must be 1–86400.")
	}
	m.pauseMu.Lock()
	defer m.pauseMu.Unlock()
	// The pause holds in memory even when saving it fails: refusing calls is
	// the safe side. The error tells the client it would not survive a restart.
	until := p.gate.pause(time.Now().UTC().Add(time.Duration(seconds) * time.Second))
	if err := m.savePauses(); err != nil {
		return ProviderPause{}, problem(503, "storage_failure", "The pause is in effect but could not be saved; a daemon restart would lift it.")
	}
	return ProviderPause{Provider: p.Name, PausedUntil: until}, nil
}

// Resume clears a provider's pause. When the cleared state cannot be saved the
// pause stays, so memory and disk never disagree in the unsafe direction.
func (m *Manager) Resume(provider string) (ProviderPause, error) {
	if err := checkID(provider); err != nil {
		return ProviderPause{}, err
	}
	p := m.provider(provider)
	if p == nil {
		return ProviderPause{}, problem(404, "not_found", "Provider not found.")
	}
	m.pauseMu.Lock()
	defer m.pauseMu.Unlock()
	previous, paused := p.gate.paused(time.Now().UTC())
	p.gate.resume()
	if err := m.savePauses(); err != nil {
		if paused {
			// The file may already be gone even though the save failed, so
			// write the restored pause back. If that fails too, the pause
			// still holds until the daemon restarts.
			p.gate.pause(previous)
			_ = m.savePauses()
		}
		return ProviderPause{}, problem(503, "storage_failure", "The pause could not be cleared on disk, so it stays in effect.")
	}
	return ProviderPause{Provider: p.Name}, nil
}

// savePauses writes every active provider pause. Callers hold pauseMu.
func (m *Manager) savePauses() error {
	now := time.Now().UTC()
	pauses := map[string]time.Time{}
	for _, p := range m.providerList() {
		if until, paused := p.gate.paused(now); paused {
			pauses[p.Name] = until
		}
	}
	return m.vault.SavePauses(pauses)
}

// requestEnvelopeLimit bounds the JSON body of the managed request endpoint:
// the largest adapter body limit in base64, plus room for URL and headers.
func (m *Manager) requestEnvelopeLimit() int64 {
	limit := int64(2 << 20)
	for _, p := range m.providerList() {
		if n := int64(base64.StdEncoding.EncodedLen(int(p.maxRequest))) + 1<<20; n > limit {
			limit = n
		}
	}
	return limit
}
func AsProblem(err error) *Problem {
	var p *Problem
	if errors.As(err, &p) && p != nil {
		copy := *p
		if copy.HTTPStatus == 0 {
			copy.HTTPStatus = 500
		}
		return &copy
	}
	return problem(500, "internal_error", "An internal error occurred.")
}

// BeginShutdown rejects queued/new renewals while in-flight requests finish.
func (m *Manager) BeginShutdown() { m.stopping.Store(true) }

// FlushAll saves in-memory rotations after requests and scheduler work drain.
// It never starts a new network operation, including during shutdown.
func (m *Manager) FlushAll() error {
	entries := m.allEntries()
	var result error
	for _, e := range entries {
		e.mu.Lock()
		if !e.deleted {
			result = errors.Join(result, m.flush(e))
		}
		e.mu.Unlock()
	}
	return result
}

func (m *Manager) cookieCaptureFailure(e *entry) error {
	return m.cookieCaptureFailureFrom(e, nil)
}

func (m *Manager) cookieCaptureFailureFrom(e *entry, candidate *State) error {
	if candidate == nil {
		candidate = e.state
	}
	return m.boundedUncertainFrom(e, candidate, "Cookie capture failed after a resource response; automatic credential reuse is paused.")
}

func (m *Manager) boundedUncertain(e *entry, message string) error {
	return m.boundedUncertainFrom(e, e.state, message)
}

func (m *Manager) boundedUncertainFrom(e *entry, candidate *State, message string) error {
	n := cloneState(candidate)
	n.PendingRequest = false
	n.PendingRefresh = false
	n.Status = "uncertain"
	n.LastError = problem(409, "renewal_uncertain", message)
	n.Revision++
	if !stateFitsVault(n) {
		// The previous state was durable, but adding terminal metadata can cross
		// the limit. Drop credentials rather than leave a reusable disk copy.
		boundTerminalState(n)
	}
	if err := m.commit(e, n); err != nil {
		return err
	}
	return n.LastError
}

func (m *Manager) resourceRequestFailure(e *entry) error {
	return m.boundedUncertain(e, "The upstream connection closed before a resource response was received; automatic credential reuse is paused.")
}
