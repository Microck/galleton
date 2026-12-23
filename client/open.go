package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// Release names one published Galleton version and its programs, keyed by
// GOOS-GOARCH. Every GitHub release has it as galleton.json: keep that file in
// your repository and embed it, so your program only ever runs that exact build.
type Release struct {
	Version string                 `json:"version"`
	Files   map[string]ReleaseFile `json:"files"`
}
type ReleaseFile struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

// Options is what a program needs from the shared daemon.
type Options struct {
	// Release is downloaded when no Galleton is installed for this user, or
	// only an older one. It is not needed with Executable.
	Release Release
	// Executable is used instead of a download, for programs that ship Galleton.
	Executable string
	// Providers are registered on every Open; repeating one changes nothing.
	Providers []ProviderConfig
	// Replace allows changing a provider that saved sessions already use.
	Replace bool
	// Dir is the state directory. Leave it empty to share the user's daemon.
	Dir string
}

// ProviderConfig is one provider in the format of docs/ADAPTERS.md.
type ProviderConfig = json.RawMessage

// DefaultDir is the state directory that all programs of a user share.
func DefaultDir() (string, error) {
	base, err := os.UserConfigDir()
	return filepath.Join(base, "galleton"), err
}

// Open connects to the user's shared daemon. It installs and starts Galleton if
// needed and registers the given providers. The daemon stops when nobody calls
// it for a while; the client then starts it again by itself.
func Open(ctx context.Context, o Options) (*Client, error) {
	dir := o.Dir
	if dir == "" {
		var err error
		if dir, err = DefaultDir(); err != nil {
			return nil, err
		}
	}
	url, token, err := up(ctx, dir, o)
	if err != nil {
		return nil, err
	}
	c, err := New(url, token)
	if err != nil {
		return nil, err
	}
	c.dir, c.up = dir, func(ctx context.Context) (string, string, error) { return up(ctx, dir, o) }
	for _, p := range o.Providers {
		if _, err := c.Register(ctx, p, o.Replace); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// updateRequired is how galleton up refuses a --min-version it does not meet.
const updateRequired = 3

func up(ctx context.Context, dir string, o Options) (string, string, error) {
	if o.Executable != "" {
		return runUp(ctx, o.Executable, dir, "")
	}
	installed := filepath.Join(dir, "bin", "galleton")
	if runtime.GOOS == "windows" {
		installed += ".exe"
	}
	if _, err := os.Stat(installed); err == nil {
		url, token, err := runUp(ctx, installed, dir, o.Release.Version)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != updateRequired {
			return url, token, err
		}
	}
	temp, err := os.MkdirTemp("", "galleton-")
	if err != nil {
		return "", "", err
	}
	defer os.RemoveAll(temp)
	program := filepath.Join(temp, filepath.Base(installed))
	if err := download(ctx, o.Release, program); err != nil {
		return "", "", err
	}
	return runUp(ctx, program, dir, "")
}

func runUp(ctx context.Context, program, dir, minimum string) (string, string, error) {
	args := []string{"up", "--dir", dir}
	if minimum != "" {
		args = append(args, "--min-version", minimum)
	}
	cmd := exec.CommandContext(ctx, program, args...)
	hideWindow(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if text := strings.TrimSpace(stderr.String()); text != "" {
			err = fmt.Errorf("%s (%w)", text, err)
		}
		return "", "", err
	}
	var endpoint struct {
		URL       string `json:"url"`
		TokenFile string `json:"token_file"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &endpoint); err != nil {
		return "", "", errors.New("galleton up gave an unexpected answer")
	}
	token, err := os.ReadFile(endpoint.TokenFile)
	return endpoint.URL, string(token), err
}

func download(ctx context.Context, release Release, target string) error {
	platform := runtime.GOOS + "-" + runtime.GOARCH
	file, ok := release.Files[platform]
	if !ok {
		return fmt.Errorf("Galleton %s has no build for %s", release.Version, platform)
	}
	u, err := url.Parse(file.URL)
	if err != nil || u.Scheme != "https" && !loopback(u) {
		return errors.New("Galleton is only downloaded over HTTPS")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", file.URL, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("could not download Galleton: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("could not download Galleton: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return fmt.Errorf("could not download Galleton: %w", err)
	}
	if sum := sha256.Sum256(raw); !strings.EqualFold(hex.EncodeToString(sum[:]), file.SHA256) {
		return errors.New("the Galleton download does not match its checksum; nothing was installed")
	}
	// A process that starts meanwhile would inherit the open file, and Linux does
	// not run a file that is open for writing.
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	return os.WriteFile(target, raw, 0700)
}
