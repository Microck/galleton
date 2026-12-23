// Package launch lets every program of a user share one Galleton daemon. Up
// finds or starts it, keeps one installed copy up to date, and publishes the
// address the daemon listens on.
package launch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Microck/galleton/client"
	"github.com/Microck/galleton/internal/core"
)

// startupLimit covers a slow machine, and an old daemon that first finishes the
// calls it is in the middle of.
const startupLimit = 45 * time.Second

const endpointFile = "endpoint.json"

// Endpoint is where the daemon of a state directory can be reached.
type Endpoint struct {
	URL       string `json:"url"`
	TokenFile string `json:"token_file"`
	Version   string `json:"version"`
	Dir       string `json:"dir"`
}

// Published is what the daemon that holds the directory's lock tells others.
type Published struct {
	URL string `json:"url"`
	// Managed is set if Up or the service started the daemon. Only then may a
	// newer version replace it: one that a person runs has its own configuration.
	Managed bool `json:"managed"`
}

func Publish(dir string, p Published) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return core.AtomicWrite(filepath.Join(dir, endpointFile), append(raw, '\n'))
}

// Unpublish removes the address. Only the daemon that holds the lock may do it:
// first when it starts, because a crash leaves the old address behind, and
// again before it stops.
func Unpublish(dir string) { _ = os.Remove(filepath.Join(dir, endpointFile)) }

// Find returns the running daemon. It reads the lock first: after a crash the
// published port may belong to someone else, who must not be sent the token.
func Find(ctx context.Context, dir string) (Endpoint, *client.Client, error) {
	ep, c, _, err := find(ctx, dir)
	return ep, c, err
}

func find(ctx context.Context, dir string) (Endpoint, *client.Client, Published, error) {
	var published Published
	ep := Endpoint{Dir: dir, TokenFile: filepath.Join(dir, "api.token")}
	running, err := core.Running(dir)
	if err != nil {
		return ep, nil, published, err
	}
	if !running {
		return ep, nil, published, errors.New("Galleton is not running; start it with galleton up")
	}
	raw, err := os.ReadFile(filepath.Join(dir, endpointFile))
	if err != nil {
		return ep, nil, published, errors.New("the running daemon has not published its address; if an older Galleton uses this directory, stop it first")
	}
	if json.Unmarshal(raw, &published) != nil || published.URL == "" {
		return ep, nil, published, errors.New("invalid daemon address file")
	}
	ep.URL = published.URL
	c, err := client.FromDir(ep.URL, dir)
	if err != nil {
		return ep, nil, published, err
	}
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ep.Version, err = c.Version(probe)
	return ep, c, published, err
}

// Executable is the installed copy that every program shares.
func Executable(dir string) string {
	name := "galleton"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(dir, "bin", name)
}

// Up returns the directory's daemon, starting it if needed. The newest version
// that any program brings along wins: it replaces the installed copy and an
// older running daemon. A daemon started here stops after idle without calls.
func Up(ctx context.Context, dir string, idle time.Duration) (Endpoint, error) {
	ctx, cancel := context.WithTimeout(ctx, startupLimit)
	defer cancel()
	l, err := lock(ctx, dir)
	if err != nil {
		return Endpoint{}, err
	}
	defer l.unlock()
	return l.up(ctx, idle)
}

// launcher holds the startup lock, so only one process starts, stops or
// replaces the daemon at a time.
type launcher struct {
	dir    string
	unlock func()
}

func lock(ctx context.Context, dir string) (*launcher, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := core.EnsureDir(dir); err != nil {
		return nil, err
	}
	for {
		unlock, ok, err := core.TryLock(filepath.Join(dir, "startup.lock"))
		if err != nil {
			return nil, err
		}
		if ok {
			return &launcher{dir, unlock}, nil
		}
		if !pause(ctx) {
			return nil, errors.New("another program is still starting Galleton")
		}
	}
}

func pause(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(25 * time.Millisecond):
		return true
	}
}

func (l *launcher) up(ctx context.Context, idle time.Duration) (Endpoint, error) {
	var exited chan error // set once this call started a daemon itself
	var retry time.Time   // a service manager may drop a start while the old daemon ends
	asked := false
	var last error
	for {
		running, err := core.Running(l.dir)
		if err != nil {
			return Endpoint{}, err
		}
		if running {
			ep, c, published, err := find(ctx, l.dir)
			last = err
			if err == nil && !Older(ep.Version, core.Version) {
				return ep, l.install(false)
			}
			if err == nil && !published.Managed {
				return Endpoint{}, fmt.Errorf("someone runs Galleton %s for %s by hand, and version %s is needed: update it, or stop it", ep.Version, l.dir, core.Version)
			}
			if err == nil && !asked {
				last = c.Shutdown(ctx)
				asked = last == nil
			}
		} else if exited != nil {
			select {
			case <-exited:
				return Endpoint{}, fmt.Errorf("Galleton stopped while starting: %s", lastLine(filepath.Join(l.dir, "daemon.log")))
			default:
			}
		} else if time.Now().After(retry) {
			asked = false
			if err := l.install(true); err != nil {
				return Endpoint{}, err
			}
			if exited, err = l.start(ctx, idle); err != nil {
				return Endpoint{}, err
			}
			retry = time.Now().Add(2 * time.Second)
		}
		if !pause(ctx) {
			if last == nil {
				last = errors.New("it did not become ready")
			}
			return Endpoint{}, fmt.Errorf("could not start Galleton in %s: %w", l.dir, last)
		}
	}
}

// install puts this program in the shared place, if nothing is there or, with
// upgrade, if that is an older version.
func (l *launcher) install(upgrade bool) error {
	target := Executable(l.dir)
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if old, err := os.Stat(target); err == nil {
		if own, err := os.Stat(self); err == nil && os.SameFile(own, old) || !upgrade {
			return nil
		}
		out, err := exec.Command(target, "version").Output()
		if err == nil && !Older(strings.TrimSpace(string(out)), core.Version) {
			return nil
		}
	}
	bin := filepath.Dir(target)
	if err := core.EnsureDir(bin); err != nil {
		return err
	}
	in, err := os.Open(self)
	if err != nil {
		return err
	}
	defer in.Close()
	next, err := os.CreateTemp(bin, ".galleton-*")
	if err != nil {
		return err
	}
	defer os.Remove(next.Name())
	_, err = io.Copy(next, in)
	if err == nil {
		err = next.Chmod(0700)
	}
	if err = errors.Join(err, next.Close()); err != nil {
		return err
	}
	replaced := target + ".old"
	_ = os.Remove(replaced)
	if err = os.Rename(next.Name(), target); err != nil {
		// Windows does not overwrite a program that is running, but it lets
		// one be renamed. The next upgrade deletes it.
		if os.Rename(target, replaced) == nil {
			err = os.Rename(next.Name(), target)
		}
	}
	return err
}

// start launches the installed copy, through the service if there is one. The
// returned channel reports the exit of a daemon that this process started.
func (l *launcher) start(ctx context.Context, idle time.Duration) (chan error, error) {
	if _, err := os.Stat(filepath.Join(l.dir, "api.token")); os.IsNotExist(err) {
		if err := core.Init(l.dir); err != nil {
			return nil, err
		}
	}
	if serviceInstalled(l.dir) && startService(ctx) == nil {
		return nil, nil
	}
	// No service, or its manager is out of reach, as in an SSH session on a Mac
	// where nobody is logged in.
	log, err := os.OpenFile(filepath.Join(l.dir, "daemon.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return nil, err
	}
	defer log.Close()
	cmd := exec.Command(Executable(l.dir), "serve", "--dir", l.dir, "--listen", "127.0.0.1:0", "--managed", "--idle-timeout", idle.String())
	cmd.Dir = l.dir
	cmd.Env = daemonEnv()
	cmd.Stderr = log
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	return exited, nil
}

// daemonEnv leaves out everything else the starting program has in its
// environment: the daemon outlives it and serves other programs too.
func daemonEnv() []string {
	env := []string{}
	for _, key := range []string{"HOME", "PATH", "TMPDIR", "XDG_CONFIG_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR", "GALLETON_MASTER_KEY",
		"USERPROFILE", "SystemRoot", "TMP", "TEMP", "APPDATA", "LOCALAPPDATA"} {
		if v, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+v)
		}
	}
	return env
}

func lastLine(path string) string {
	raw, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if line := lines[len(lines)-1]; line != "" {
		return line
	}
	return "no error was reported"
}

// Older reports whether version a comes before version b.
func Older(a, b string) bool {
	x, y := numbers(a), numbers(b)
	for i := range x {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return false
}
func numbers(version string) (out [3]int) {
	for i, part := range strings.SplitN(strings.TrimPrefix(version, "v"), ".", 3) {
		out[i], _ = strconv.Atoi(part)
	}
	return out
}
