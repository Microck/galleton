package core

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxRevision = uint64(1<<53 - 1)
const revisionWatermarkFile = ".revision-watermark"

// Vault owns an exclusive OS file lock. It is a single-host store, not a
// distributed database. Keys and credentials never appear in log messages.
type Vault struct {
	dir        string
	aead       cipher.AEAD
	lock       *os.File
	revisionMu sync.Mutex
	revision   uint64
	// saveHook is a test-only fault injection point, before replacing the file.
	saveHook     func(*State) error
	revisionHook func()
	// pauseSyncHook is a test-only fault injection point standing in for the
	// final directory sync, after the pause file was replaced or removed.
	pauseSyncHook func() error
}

func DefaultDir() string {
	d, err := os.UserConfigDir()
	if err != nil {
		d = "."
	}
	return filepath.Join(d, "galleton")
}

var errLocked = errors.New("state directory is already locked by another daemon")

const daemonLock = "daemon.lock"

func lockDirectory(dir string) (*os.File, error) {
	return lockFile(filepath.Join(dir, daemonLock), false)
}

// Running reports whether a daemon owns the state directory. The operating
// system drops the lock with the process, so this also holds after a crash.
func Running(dir string) (bool, error) {
	// Shared, so that two callers do not mistake each other for the daemon.
	lock, err := lockFile(filepath.Join(dir, daemonLock), true)
	if errors.Is(err, errLocked) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, unlockFile(lock)
}

// TryLock takes a lock file in the state directory; ok is false while another
// process holds it.
func TryLock(path string) (unlock func(), ok bool, err error) {
	lock, err := lockFile(path, false)
	if errors.Is(err, errLocked) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return func() { _ = unlockFile(lock) }, true, nil
}
func randomBytes(n int) ([]byte, error) { b := make([]byte, n); _, err := rand.Read(b); return b, err }

func safeRead(path string, limit int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, errors.New("expected a bounded regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit+1))
}

func createSecret(path string, size int, text bool) error {
	if _, err := os.Lstat(path); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	b, err := randomBytes(size)
	if err != nil {
		return err
	}
	if text {
		b = []byte(base64.RawURLEncoding.EncodeToString(b) + "\n")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(path)
		}
	}()
	if _, err = f.Write(b); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	ok = true
	return nil
}
func EnsureDir(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if filepath.Dir(abs) == abs {
		return errors.New("a filesystem root cannot be a private state directory")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("state directory must not be a symlink")
	}
	return os.Chmod(dir, 0700)
}
func Init(dir string) error {
	if err := EnsureDir(dir); err != nil {
		return err
	}
	lock, err := lockDirectory(dir)
	if err != nil {
		return err
	}
	defer unlockFile(lock)
	if os.Getenv("GALLETON_MASTER_KEY") == "" {
		if err = createSecret(filepath.Join(dir, "master.key"), 32, false); err != nil {
			return err
		}
	} else {
		if _, err = masterKey(dir); err != nil {
			return err
		}
	}
	if err = createSecret(filepath.Join(dir, "api.token"), 32, true); err != nil {
		return err
	}
	configPath := filepath.Join(dir, "adapters.json")
	if _, err = os.Stat(configPath); os.IsNotExist(err) {
		return AtomicWrite(configPath, []byte("{\"providers\": []}\n"))
	}
	return err
}
func masterKey(dir string) ([]byte, error) {
	if encoded := os.Getenv("GALLETON_MASTER_KEY"); encoded != "" {
		b, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(b) != 32 {
			return nil, errors.New("GALLETON_MASTER_KEY must be base64 encoding of exactly 32 random bytes")
		}
		return b, nil
	}
	b, err := safeRead(filepath.Join(dir, "master.key"), 32)
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, errors.New("invalid master key file")
	}
	return b, nil
}
func ReadAPIToken(dir string) (string, error) {
	b, err := safeRead(filepath.Join(dir, "api.token"), 256)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(b))
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 32 {
		return "", errors.New("invalid API token file")
	}
	return token, nil
}

// sourceKey reads the key of a vault that sessions are adopted from. Its own key
// file wins, because GALLETON_MASTER_KEY belongs to the adopting daemon.
func sourceKey(dir string) ([]byte, error) {
	if b, err := safeRead(filepath.Join(dir, "master.key"), 32); err == nil && len(b) == 32 {
		return b, nil
	}
	return masterKey(dir)
}
func OpenVault(dir string) (*Vault, error) { return openVault(dir, masterKey) }
func openVault(dir string, masterKey func(string) ([]byte, error)) (*Vault, error) {
	if err := EnsureDir(dir); err != nil {
		return nil, err
	}
	lock, err := lockDirectory(dir)
	// Running holds the lock for an instant to see whether a daemon does.
	for deadline := time.Now().Add(time.Second); errors.Is(err, errLocked) && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
		lock, err = lockDirectory(dir)
	}
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Vault, error) { unlockFile(lock); return nil, err }
	key, err := masterKey(dir)
	if err != nil {
		return fail(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return fail(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return fail(err)
	}
	revision, err := loadRevisionWatermark(dir)
	if err != nil {
		return fail(err)
	}
	return &Vault{dir: dir, aead: aead, lock: lock, revision: revision}, nil
}
func (v *Vault) Close() error {
	if v.lock == nil {
		return nil
	}
	err := unlockFile(v.lock)
	v.lock = nil
	return err
}
func (v *Vault) Save(s *State) error {
	if err := checkID(s.ID); err != nil {
		return err
	}
	if v.saveHook != nil {
		if err := v.saveHook(s); err != nil {
			return err
		}
	}
	if err := v.recordRevision(s.Revision); err != nil {
		return err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if len(raw) > 1<<20 {
		return errors.New("session state is too large")
	}
	// Keep the existing on-disk format and authenticated-data namespace stable
	// across the package rename so existing explicit --dir state remains readable.
	blob, err := v.seal(raw, "sessionkit:v1:"+s.ID)
	if err != nil {
		return err
	}
	return AtomicWrite(filepath.Join(v.dir, sessionFilename(s.ID)), blob)
}

// providerPausesFile holds client-set provider pauses, so a restart does not
// lift a pause that a client set after seeing a block. It is encrypted and
// authenticated like session state.
const providerPausesFile = "provider-pauses.v1"

func (v *Vault) seal(raw []byte, ad string) ([]byte, error) {
	nonce, err := randomBytes(v.aead.NonceSize())
	if err != nil {
		return nil, err
	}
	blob := append([]byte("SK01"), nonce...)
	return v.aead.Seal(blob, nonce, raw, []byte(ad)), nil
}

func (v *Vault) open(b []byte, ad string) ([]byte, error) {
	n := v.aead.NonceSize()
	if len(b) < 4+n+v.aead.Overhead() || !bytes.Equal(b[:4], []byte("SK01")) {
		return nil, errors.New("invalid encrypted vault entry")
	}
	plain, err := v.aead.Open(nil, b[4:4+n], b[4+n:], []byte(ad))
	if err != nil {
		return nil, errors.New("vault authentication failed; wrong key or damaged state")
	}
	return plain, nil
}

// SavePauses replaces the stored provider pauses. An empty map removes the file.
// An error can come after the file already changed (a failed directory sync),
// so callers that roll back must save the restored state again.
func (v *Vault) SavePauses(pauses map[string]time.Time) error {
	path := filepath.Join(v.dir, providerPausesFile)
	if len(pauses) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		if v.pauseSyncHook != nil {
			return v.pauseSyncHook()
		}
		return syncDir(v.dir)
	}
	raw, err := json.Marshal(pauses)
	if err != nil {
		return err
	}
	blob, err := v.seal(raw, "galleton:provider-pauses:v1")
	if err != nil {
		return err
	}
	if err := AtomicWrite(path, blob); err != nil {
		return err
	}
	if v.pauseSyncHook != nil {
		return v.pauseSyncHook()
	}
	return nil
}

// LoadPauses returns the stored provider pauses; none when the file is absent.
func (v *Vault) LoadPauses() (map[string]time.Time, error) {
	b, err := safeRead(filepath.Join(v.dir, providerPausesFile), 64<<10)
	if os.IsNotExist(err) {
		return map[string]time.Time{}, nil
	}
	if err != nil {
		return nil, err
	}
	plain, err := v.open(b, "galleton:provider-pauses:v1")
	if err != nil {
		return nil, err
	}
	pauses := map[string]time.Time{}
	if json.Unmarshal(plain, &pauses) != nil {
		return nil, errors.New("invalid provider pause state")
	}
	return pauses, nil
}

// providersFile holds the providers that programs registered through the API,
// encrypted because a proxy URL may carry credentials.
const providersFile = "registered-providers.v1"

func (v *Vault) SaveProviders(providers map[string]json.RawMessage) error {
	raw, err := json.Marshal(providers)
	if err != nil {
		return err
	}
	blob, err := v.seal(raw, "galleton:registered-providers:v1")
	if err != nil {
		return err
	}
	return AtomicWrite(filepath.Join(v.dir, providersFile), blob)
}

func (v *Vault) LoadProviders() (map[string]json.RawMessage, error) {
	b, err := safeRead(filepath.Join(v.dir, providersFile), 64<<20)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	plain, err := v.open(b, "galleton:registered-providers:v1")
	if err != nil {
		return nil, err
	}
	var providers map[string]json.RawMessage
	if json.Unmarshal(plain, &providers) != nil {
		return nil, errors.New("invalid registered providers")
	}
	return providers, nil
}

func loadRevisionWatermark(dir string) (uint64, error) {
	b, err := safeRead(filepath.Join(dir, revisionWatermarkFile), 64)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	revision, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || revision > maxRevision {
		return 0, errors.New("invalid revision watermark")
	}
	return revision, nil
}

func (v *Vault) writeRevisionLocked(revision uint64) error {
	if revision > maxRevision {
		return errors.New("revision limit reached")
	}
	if err := AtomicWrite(filepath.Join(v.dir, revisionWatermarkFile), []byte(strconv.FormatUint(revision, 10)+"\n")); err != nil {
		return err
	}
	v.revision = revision
	return nil
}

func (v *Vault) recordRevision(revision uint64) error {
	if revision == 0 {
		return nil
	}
	v.revisionMu.Lock()
	defer v.revisionMu.Unlock()
	if revision <= v.revision {
		return nil
	}
	return v.writeRevisionLocked(revision)
}

func (v *Vault) nextRevision(after uint64) (uint64, error) {
	v.revisionMu.Lock()
	defer v.revisionMu.Unlock()
	if v.revisionHook != nil {
		v.revisionHook()
	}
	if after >= maxRevision || v.revision >= maxRevision {
		return 0, errors.New("revision limit reached")
	}
	revision := uint64(time.Now().UnixMilli())
	if revision <= after {
		revision = after + 1
	}
	if revision <= v.revision {
		revision = v.revision + 1
	}
	if revision > maxRevision {
		return 0, errors.New("revision limit reached")
	}
	if err := v.writeRevisionLocked(revision); err != nil {
		return 0, err
	}
	return revision, nil
}

func sessionFilename(id string) string {
	return "s-" + hex.EncodeToString([]byte(id)) + ".session-v2"
}

func (v *Vault) LoadAll() ([]*State, error) {
	entries, err := os.ReadDir(v.dir)
	if err != nil {
		return nil, err
	}
	out := []*State{}
	var loadedRevision uint64
	current := map[string]bool{}
	for _, f := range entries {
		if strings.HasSuffix(f.Name(), ".session-v2") {
			encoded := strings.TrimSuffix(strings.TrimPrefix(f.Name(), "s-"), ".session-v2")
			raw, err := hex.DecodeString(encoded)
			id := string(raw)
			if err != nil || checkID(id) != nil || f.Name() != sessionFilename(id) {
				return nil, errors.New("invalid session filename")
			}
			current[id] = true
		}
	}
	type legacyEntry struct {
		name  string
		state *State
	}
	var legacy []legacyEntry
	for _, f := range entries {
		isLegacy := strings.HasSuffix(f.Name(), ".session")
		if !isLegacy && !strings.HasSuffix(f.Name(), ".session-v2") {
			continue
		}
		id := strings.TrimSuffix(f.Name(), ".session")
		if !isLegacy {
			raw, _ := hex.DecodeString(strings.TrimSuffix(strings.TrimPrefix(f.Name(), "s-"), ".session-v2"))
			id = string(raw)
		}
		if err := checkID(id); err != nil {
			return nil, errors.New("invalid session filename")
		}
		b, err := safeRead(filepath.Join(v.dir, f.Name()), (1<<20)+128)
		if err != nil {
			return nil, err
		}
		plain, err := v.open(b, "sessionkit:v1:"+id)
		if err != nil {
			return nil, err
		}
		var s State
		if json.Unmarshal(plain, &s) != nil || s.ID != id {
			return nil, errors.New("invalid vault state")
		}
		if isLegacy {
			legacy = append(legacy, legacyEntry{f.Name(), &s})
		}
		if !isLegacy || !current[id] {
			out = append(out, &s)
			if s.Revision > loadedRevision {
				loadedRevision = s.Revision
			}
		}
		if len(out) > 1024 {
			return nil, errors.New("too many sessions")
		}
	}
	if err := v.recordRevision(loadedRevision); err != nil {
		return nil, err
	}
	// New-format entries are authoritative after an interrupted migration.
	// Validate every ciphertext before changing any legacy file.
	for _, old := range legacy {
		if !current[old.state.ID] {
			if err := v.Save(old.state); err != nil {
				return nil, err
			}
		}
		if err := os.Remove(filepath.Join(v.dir, old.name)); err != nil {
			return nil, err
		}
	}
	if len(legacy) > 0 {
		if err := syncDir(v.dir); err != nil {
			return nil, err
		}
	}
	return out, nil
}
func (v *Vault) Delete(id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(v.dir, sessionFilename(id))); err != nil && !os.IsNotExist(err) {
		return err
	}
	return syncDir(v.dir)
}
func AtomicWrite(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".pending-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = replaceFile(name, path); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	return syncDir(dir)
}
