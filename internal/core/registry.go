package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"time"
)

// Several programs share one daemon, so each registers its own provider while
// the daemon runs. Registrations are saved encrypted in the vault, which is why
// they may carry a proxy URL with credentials. Providers in the configuration
// file belong to the operator and always win.

const maxRegistrations = 128

// Registration is the outcome of a Register call.
type Registration struct {
	ProviderInfo
	Changed bool `json:"changed"`
}

func (m *Manager) provider(name string) *Provider {
	m.providersMu.RLock()
	defer m.providersMu.RUnlock()
	return m.providers[name]
}

func (m *Manager) providerList() []*Provider {
	m.providersMu.RLock()
	defer m.providersMu.RUnlock()
	out := make([]*Provider, 0, len(m.providers))
	for _, p := range m.providers {
		out = append(out, p)
	}
	return out
}

func decodeProvider(raw []byte) (Provider, error) {
	var p Provider
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, err
	}
	if _, err := d.Token(); err != io.EOF {
		return p, errors.New("expected one JSON object")
	}
	return p, nil
}

// loadRegistrations adds saved registrations to the configured providers. One
// this version cannot read stays saved and is skipped: a single program's
// provider must not stop the daemon for all the others.
func (m *Manager) loadRegistrations() error {
	saved, err := m.vault.LoadProviders()
	if err != nil {
		return err
	}
	for name, raw := range saved {
		m.registered[name] = raw
		if m.providers[name] != nil {
			continue
		}
		in, err := decodeProvider(raw)
		if err != nil {
			continue
		}
		if p, err := compileProvider(in, true); err == nil && p.Name == name {
			m.providers[name] = p
		}
	}
	return nil
}

// Register adds or updates a provider without a restart. Repeating a
// registration changes nothing. While sessions use the provider, a change to
// what their credentials mean, where they may go, or which proxy carries them
// is refused unless replace is set, so two programs that picked the same name
// cannot break each other. Even with replace, sessions imported under a
// different credential definition stop until they are reconnected: stored
// credentials never follow a provider to a new destination.
func (m *Manager) Register(name string, in Provider, replace bool) (Registration, error) {
	if m.stopping.Load() {
		return Registration{}, problem(503, "shutting_down", "The daemon is shutting down.")
	}
	if in.Name == "" {
		in.Name = name
	}
	if in.Name != name {
		return Registration{}, invalid("The provider name does not match the URL.")
	}
	if in.ProxyEnv != "" || in.ClientSecretEnv != "" {
		// The daemon is shared, so its environment is not the caller's.
		return Registration{}, invalid("A registered provider cannot read environment variables. Use proxy, which is stored encrypted; client_secret_env needs the configuration file.")
	}
	next, err := compileProvider(in, true)
	if err != nil {
		return Registration{}, invalid("Invalid provider: " + err.Error())
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return Registration{}, err
	}
	m.registerMu.Lock()
	defer m.registerMu.Unlock()
	old := m.provider(name)
	if m.configured[name] {
		if old.hash != next.hash || in.Proxy != "" && next.proxyURL != old.proxyURL {
			return Registration{}, problem(409, "provider_conflict", "The daemon's configuration file defines this provider differently.")
		}
		return Registration{ProviderInfo: old.info()}, nil
	}
	if old != nil && bytes.Equal(m.registered[name], raw) {
		return Registration{ProviderInfo: old.info()}, nil
	}
	rebound := old != nil && old.hash != next.hash
	conflict := false
	if old == nil {
		// The daemon was started without this provider; its sessions tell.
		conflict = len(m.mismatched(next)) > 0
	} else if rebound || old.proxyURL != next.proxyURL {
		conflict = m.inUse(name)
	}
	if conflict && !replace {
		return Registration{}, problem(409, "provider_conflict", "Saved sessions use this provider with another definition or proxy. Register with replace to change it.")
	}
	if len(m.registered) >= maxRegistrations && m.registered[name] == nil {
		return Registration{}, invalid("The provider limit was reached.")
	}
	saved := maps.Clone(m.registered)
	saved[name] = raw
	if err := m.vault.SaveProviders(saved); err != nil {
		return Registration{}, problem(503, "storage_failure", "The provider could not be saved; nothing changed.")
	}
	m.registered = saved
	if old != nil {
		next.gate = old.gate // A pause and the pacing schedule outlive the update.
	}
	m.providersMu.Lock()
	m.providers[name] = next
	m.providersMu.Unlock()
	if old == nil || rebound {
		m.stopMismatched(next)
	}
	return Registration{ProviderInfo: next.info(), Changed: true}, nil
}

// Unregister removes a registration that no session uses.
func (m *Manager) Unregister(name string) error {
	if err := checkID(name); err != nil {
		return err
	}
	m.registerMu.Lock()
	defer m.registerMu.Unlock()
	if m.configured[name] {
		return problem(409, "provider_conflict", "The daemon's configuration file defines this provider.")
	}
	if m.registered[name] == nil {
		return problem(404, "not_found", "Provider not found.")
	}
	if m.inUse(name) {
		return problem(409, "provider_in_use", "Forget the sessions of this provider first.")
	}
	saved := maps.Clone(m.registered)
	delete(saved, name)
	if err := m.vault.SaveProviders(saved); err != nil {
		return problem(503, "storage_failure", "The provider could not be removed; nothing changed.")
	}
	m.registered = saved
	m.providersMu.Lock()
	delete(m.providers, name)
	m.providersMu.Unlock()
	return nil
}

func (m *Manager) inUse(provider string) bool {
	for _, s := range m.List() {
		if s.Provider == provider {
			return true
		}
	}
	return false
}

// mismatched returns the sessions that were imported under another credential
// definition of the provider.
func (m *Manager) mismatched(p *Provider) []*entry {
	var out []*entry
	for _, e := range m.allEntries() {
		e.mu.Lock()
		if !e.deleted && e.state.Provider == p.Name && e.state.ConfigHash != p.hash {
			out = append(out, e)
		}
		e.mu.Unlock()
	}
	return out
}

// stopMismatched records that sessions do not fit their provider any more. It
// is only bookkeeping: ensure compares the definitions on every use.
func (m *Manager) stopMismatched(p *Provider) {
	for _, e := range m.mismatched(p) {
		e.mu.Lock()
		// It may have been reconnected in between.
		if !e.deleted && e.state.ConfigHash != p.hash {
			n := cloneState(e.state)
			stopForConfiguration(n)
			_ = m.commit(e, n) // A failed write stays dirty and is retried.
		}
		e.mu.Unlock()
	}
}

// KeptSession is a session Adopt left where it was, and why.
type KeptSession struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

type Adoption struct {
	Adopted []string      `json:"adopted"`
	Kept    []KeptSession `json:"kept"`
}

// Adopt moves the sessions of another Galleton state directory into this one,
// so a program that ran its own daemon can join the shared one without a new
// login. Its provider must be registered first, with the same credential
// definition. Each session is saved here before it is deleted there, and two
// daemons never hold it at once. Repeating an interrupted call finishes it.
func (m *Manager) Adopt(dir string) (Adoption, error) {
	out := Adoption{Adopted: []string{}, Kept: []KeptSession{}}
	if m.stopping.Load() {
		return out, problem(503, "shutting_down", "The daemon is shutting down.")
	}
	if !filepath.IsAbs(dir) {
		return out, invalid("dir must be an absolute path.")
	}
	from, err := os.Lstat(dir)
	if err != nil || !from.IsDir() {
		return out, problem(404, "not_found", "The state directory does not exist.")
	}
	if own, err := os.Stat(m.vault.dir); err != nil || os.SameFile(own, from) {
		return out, invalid("That is this daemon's own state directory.")
	}
	source, err := openVault(dir, sourceKey)
	if errors.Is(err, errLocked) {
		return out, problem(409, "vault_in_use", "Another daemon is using that state directory; stop it first.")
	}
	if err != nil {
		return out, invalid("That state directory cannot be opened.")
	}
	defer source.Close()
	states, err := source.LoadAll()
	if err != nil {
		return out, invalid("The sessions in that state directory cannot be read.")
	}
	pauses, err := source.LoadPauses()
	if err != nil {
		return out, invalid("The provider pauses in that state directory cannot be read.")
	}
	// First the pauses: the scheduler may renew a session as soon as it is here,
	// and a pause means that the provider is blocking such calls.
	if err := m.adoptPauses(pauses); err != nil {
		return out, err
	}
	for _, s := range states {
		reason, err := m.adopt(source, s)
		if err != nil {
			return out, err
		}
		if reason != "" {
			out.Kept = append(out.Kept, KeptSession{ID: s.ID, Reason: reason})
		} else {
			out.Adopted = append(out.Adopted, s.ID)
		}
	}
	return out, nil
}

func (m *Manager) adoptPauses(pauses map[string]time.Time) error {
	m.pauseMu.Lock()
	defer m.pauseMu.Unlock()
	now := time.Now().UTC()
	for name, until := range pauses {
		if p := m.provider(name); p != nil && until.After(now) {
			if limit := now.Add(maxPause); until.After(limit) {
				until = limit
			}
			p.gate.pause(until)
		}
	}
	if err := m.savePauses(); err != nil {
		return problem(503, "storage_failure", "The provider pauses could not be saved; no session moved.")
	}
	return nil
}

func (m *Manager) adopt(source *Vault, s *State) (string, error) {
	p := m.provider(s.Provider)
	if p == nil {
		return "provider_not_registered", nil
	}
	if s.ConfigHash != p.hash {
		return "provider_differs", nil
	}
	interrupted(s)
	e := &entry{state: s}
	e.mu.Lock() // Until the old copy is gone, nothing may renew this one.
	defer e.mu.Unlock()
	m.mu.Lock()
	if old := m.entries[s.ID]; old != nil {
		m.mu.Unlock()
		meta := old.snapshot.Load()
		if meta == nil || !meta.CreatedAt.Equal(s.CreatedAt) || meta.Provider != s.Provider {
			return "id_in_use", nil
		}
		// An earlier call saved it here and stopped before deleting it there.
		if err := source.Delete(s.ID); err != nil {
			return "", storageProblem()
		}
		return "", nil
	}
	if len(m.entries) >= 1024 {
		m.mu.Unlock()
		return "session_limit", nil
	}
	m.entries[s.ID] = e
	m.mu.Unlock()
	if err := m.vault.Save(s); err != nil {
		e.deleted = true
		m.mu.Lock()
		delete(m.entries, s.ID)
		m.mu.Unlock()
		return "", storageProblem()
	}
	e.publish()
	if err := source.Delete(s.ID); err != nil {
		return "", problem(503, "storage_failure", "A session was copied but the original could not be deleted. Repeat the call, and do not start the other daemon before it succeeds.")
	}
	return "", nil
}
