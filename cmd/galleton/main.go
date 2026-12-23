package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Microck/galleton/client"
	"github.com/Microck/galleton/cookiefile"
	"github.com/Microck/galleton/internal/core"
	"github.com/Microck/galleton/internal/launch"
)

const usage = `Usage: galleton COMMAND [FLAGS] [ARGUMENT]

Every program on this computer can share one Galleton. A program runs up,
registers its provider once, and then uses the local API.

Share the daemon
  up                    start it if needed and print its address as JSON
  service install       keep it running from login on, to renew unattended
  service remove        stop that; saved sessions stay
  service status
  register FILE         add or update a provider (- reads stdin)
  unregister NAME       remove a provider that no session uses
  adopt DIR             move the sessions of another state directory here
  providers             list the providers
  pause, resume NAME    hold a provider (--seconds N) or release it
  shutdown              stop the daemon

Sessions
  connect ID            save a login, from credentials JSON on stdin or from
                        --cookies FILE --provider NAME
  list                  list the sessions
  status, refresh, forget ID
  headers, request ID   use a session (--url URL)

Run it yourself
  init                  create the state directory
  serve                 run in the foreground, by default on 127.0.0.1:8766

Flags go before the argument. galleton COMMAND --help lists them.
`

// updateRequired tells the program that ran up to bring a newer Galleton.
const updateRequired = 3

var errUpdateRequired = errors.New("the installed Galleton is older than --min-version")

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "galleton:", err)
		if errors.Is(err, errUpdateRequired) {
			os.Exit(updateRequired)
		}
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Print("Galleton " + core.Version + "\n\n" + usage)
		return nil
	}
	if args[0] == "version" {
		fmt.Println(core.Version)
		return nil
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	f.SetOutput(os.Stderr)
	dir := f.String("dir", core.DefaultDir(), "private state directory")
	addr := f.String("listen", "127.0.0.1:8766", "daemon loopback listen address")
	base := f.String("api", "", "daemon URL (default: the running daemon of --dir)")
	idle := f.Duration("idle-timeout", 10*time.Minute, "stop after this long without API calls; serve runs on unless this is set (up, serve)")
	managed := f.Bool("managed", false, "let up replace this daemon with a newer version; up and the service set it (serve)")
	minVersion := f.String("min-version", "", "exit with status 3 if this Galleton is older (up)")
	config := f.String("config", "", "provider configuration JSON (serve)")
	rawURL := f.String("url", "", "upstream URL (headers or request)")
	method := f.String("method", "GET", "upstream method (request)")
	provider := f.String("provider", "", "provider name (connect --cookies)")
	cookies := f.String("cookies", "", "cookie export file, or - for stdin (connect)")
	format := f.String("format", "auto", "cookie export format: auto, netscape, json or header (connect)")
	cookieOrigin := f.String("cookie-origin", "", "origin for cookies without a domain (connect)")
	credentials := f.String("credentials", "", "credentials JSON file instead of stdin (connect)")
	replace := f.Bool("replace", false, "reconnect an existing session; needs --expected-revision (connect --cookies)")
	expectedRevision := f.Uint64("expected-revision", 0, "current session revision when replacing (connect --cookies)")
	seconds := f.Int("seconds", 0, "pause length in seconds, 1-86400 (pause)")
	var startPauses pauseFlags
	f.Var(&startPauses, "pause", "start with a provider paused, as PROVIDER=SECONDS (1-86400); repeatable (serve)")
	command, rest := args[0], args[1:]
	if command == "service" && len(rest) > 0 {
		command, rest = "service "+rest[0], rest[1:]
	}
	if err := f.Parse(rest); err != nil {
		return err
	}
	idleSet := false
	f.Visit(func(set *flag.Flag) { idleSet = idleSet || set.Name == "idle-timeout" })
	if *idle <= 0 {
		return errors.New("--idle-timeout must be positive")
	}
	ctx := context.Background()
	switch command {
	case "up":
		if *minVersion != "" && launch.Older(core.Version, *minVersion) {
			return errUpdateRequired
		}
		endpoint, err := launch.Up(ctx, *dir, *idle)
		if err != nil {
			return err
		}
		return printJSON(endpoint)
	case "service install":
		endpoint, err := launch.InstallService(ctx, *dir)
		if err != nil {
			return err
		}
		return printJSON(endpoint)
	case "service remove":
		if err := launch.RemoveService(ctx, *dir); err != nil {
			return err
		}
		return printJSON(map[string]bool{"installed": false})
	case "service status":
		return printJSON(map[string]bool{"installed": launch.ServiceInstalled(*dir)})
	case "init":
		if err := core.Init(*dir); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "Initialized private state directory:", *dir)
		return nil
	case "serve":
		if *config == "" {
			*config = filepath.Join(*dir, "adapters.json")
		}
		cfg, err := core.LoadConfig(*config)
		if err != nil {
			return err
		}
		token, err := core.ReadAPIToken(*dir)
		if err != nil {
			return err
		}
		vault, err := core.OpenVault(*dir)
		if err != nil {
			return err
		}
		defer vault.Close()
		launch.Unpublish(*dir)
		manager, err := core.NewManager(vault, cfg)
		if err != nil {
			return err
		}
		// Apply start pauses before the scheduler runs or any client can call,
		// so no renewal or managed request reaches a provider a client wanted
		// held while the daemon was stopped.
		for _, sp := range startPauses {
			if _, err := manager.Pause(sp.provider, sp.seconds); err != nil {
				return fmt.Errorf("--pause %s=%d: %w", sp.provider, sp.seconds, err)
			}
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		calls := &activity{}
		srv, err := core.NewServer(*addr, calls.track(core.HandlerWithShutdown(manager, token, stop)))
		if err != nil {
			return err
		}
		listener, err := net.Listen("tcp", *addr)
		if err != nil {
			return err
		}
		// Other programs find the daemon here, whatever port it got.
		if err := launch.Publish(*dir, launch.Published{URL: "http://" + listener.Addr().String(), Managed: *managed}); err != nil {
			return err
		}
		if idleSet {
			go calls.stopWhenIdle(ctx, *idle, stop)
		}
		// Handle platform termination signals as well as Ctrl-C.
		registerTerminate(stop)
		schedulerCtx, cancelScheduler := context.WithCancel(context.Background())
		schedulerDone := make(chan struct{})
		go func() { manager.RunScheduler(schedulerCtx); close(schedulerDone) }()
		serveDone := make(chan error, 1)
		go func() { serveDone <- srv.Serve(listener) }()
		fmt.Fprintln(os.Stderr, "Galleton listening on", listener.Addr(), "(authenticated loopback API)")
		select {
		case err = <-serveDone:
		case <-ctx.Done():
		}
		launch.Unpublish(*dir)
		manager.BeginShutdown()
		cancelScheduler()
		// No new requests; wait for complete renewal/persistence before closing the vault.
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		shutdownErr := srv.Shutdown(shutdownCtx)
		<-schedulerDone
		flushErr := manager.FlushAll()
		if flushErr != nil {
			return errors.Join(shutdownErr, flushErr)
		}
		if shutdownErr != nil {
			return shutdownErr
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
	var c *client.Client
	var err error
	if *base == "" {
		_, c, err = launch.Find(ctx, *dir)
	} else {
		c, err = client.FromDir(*base, *dir)
	}
	if err != nil {
		return err
	}
	var out any
	if args[0] == "list" {
		out, err = c.List(ctx)
	} else if args[0] == "shutdown" {
		err = c.Shutdown(ctx)
		out = map[string]bool{"stopping": err == nil}
	} else if args[0] == "providers" {
		out, err = c.Providers(ctx)
	} else {
		if f.NArg() != 1 {
			return errors.New("this command needs one argument after its flags; see galleton help")
		}
		id := f.Arg(0)
		switch args[0] {
		case "register":
			out, err = register(ctx, c, id, *replace)
		case "unregister":
			err = c.Unregister(ctx, id)
			out = map[string]bool{"deleted": err == nil}
		case "adopt":
			var from string
			if from, err = filepath.Abs(id); err == nil {
				out, err = c.Adopt(ctx, from)
			}
		case "pause":
			out, err = c.Pause(ctx, id, *seconds)
		case "resume":
			out, err = c.Resume(ctx, id)
		case "connect":
			var input client.Credentials
			if *cookies == "" || *credentials != "" {
				input, err = readCredentials(*credentials)
				if err != nil {
					return err
				}
			}
			if *provider != "" {
				input.Provider = *provider
			}
			if *cookieOrigin != "" {
				input.CookieOrigin = *cookieOrigin
			}
			if *replace {
				if *expectedRevision == 0 {
					return errors.New("--replace needs --expected-revision; read it with galleton status")
				}
				input.Replace = true
				input.ExpectedRevision = expectedRevision
			}
			if input.Provider == "" {
				return errors.New("connect needs a provider: use --provider or a credentials JSON object")
			}
			if *cookies != "" {
				hosts, err := providerHosts(ctx, c, input.Provider)
				if err != nil {
					return err
				}
				parsed, used, err := readCookies(*cookies, *format, hosts)
				if err != nil {
					return err
				}
				input.Cookies = append(input.Cookies, parsed...)
				fmt.Fprintf(os.Stderr, "Kept %d cookies (%s) for %s.\n", len(parsed), used, strings.Join(hosts, ", "))
			}
			out, err = c.Connect(ctx, id, input)
		case "status":
			out, err = c.Status(ctx, id)
		case "refresh":
			out, err = c.Refresh(ctx, id)
		case "forget":
			err = c.Forget(ctx, id)
			out = map[string]bool{"deleted": err == nil}
		case "headers":
			out, err = c.Headers(ctx, id, *rawURL)
		case "request":
			response, requestErr := c.Request(ctx, id, *method, *rawURL, nil, nil)
			err = requestErr
			out = map[string]any{"status": response.Status, "headers": response.Headers, "body": string(response.Body), "revision": response.Revision}
		default:
			return errors.New("unknown command; run galleton help")
		}
	}
	if err != nil {
		return err
	}
	return printJSON(out)
}

func printJSON(out any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// activity lets a daemon that a program started stop once nobody uses it.
type activity struct {
	open atomic.Int64 // calls being answered
	last atomic.Int64 // when the latest call ended, in Unix nanoseconds
}

func (a *activity) track(next http.Handler) http.Handler {
	a.last.Store(time.Now().UnixNano())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.open.Add(1)
		defer func() { a.last.Store(time.Now().UnixNano()); a.open.Add(-1) }()
		next.ServeHTTP(w, r)
	})
}

func (a *activity) stopWhenIdle(ctx context.Context, limit time.Duration, stop func()) {
	for {
		left := limit
		if a.open.Load() == 0 {
			left = time.Until(time.Unix(0, a.last.Load()).Add(limit))
		}
		if left <= 0 {
			stop()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(left):
		}
	}
}

// register reads one provider, or a configuration file with several.
func register(ctx context.Context, c *client.Client, path string, replace bool) (any, error) {
	var source io.Reader = os.Stdin
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		source = file
	}
	raw, err := io.ReadAll(io.LimitReader(source, 1<<20))
	if err != nil {
		return nil, err
	}
	var file struct {
		Providers []client.ProviderConfig `json:"providers"`
	}
	if json.Unmarshal(raw, &file) != nil {
		return nil, errors.New("register reads one provider, or an object with a providers list")
	}
	if file.Providers == nil {
		file.Providers = []client.ProviderConfig{raw}
	}
	out := []client.Provider{}
	for _, p := range file.Providers {
		provider, err := c.Register(ctx, p, replace)
		if err != nil {
			return nil, err
		}
		out = append(out, provider)
	}
	return out, nil
}

// readCredentials decodes one credentials JSON object from path, or stdin.
func readCredentials(path string) (client.Credentials, error) {
	var input client.Credentials
	var source io.Reader = os.Stdin
	if path != "" {
		file, err := os.Open(path)
		if err != nil {
			return input, err
		}
		defer file.Close()
		source = file
	}
	d := json.NewDecoder(io.LimitReader(source, 2<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(&input); err != nil {
		return input, errors.New("connect reads one credentials JSON object from stdin or --credentials")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return input, errors.New("only one credentials JSON object is accepted")
	}
	return input, nil
}

// providerHosts returns the host names of a provider's origins, so a
// whole-browser export is narrowed before it is sent to the daemon.
func providerHosts(ctx context.Context, c *client.Client, name string) ([]string, error) {
	providers, err := c.Providers(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range providers {
		if p.Name != name {
			continue
		}
		var hosts []string
		for _, origin := range p.Origins {
			u, err := url.Parse(origin)
			if err != nil || u.Hostname() == "" {
				return nil, fmt.Errorf("provider %s lists an invalid origin", name)
			}
			hosts = append(hosts, strings.ToLower(u.Hostname()))
		}
		return hosts, nil
	}
	return nil, fmt.Errorf("unknown provider %q; see galleton providers", name)
}

// readCookies parses a cookie export locally and keeps only cookies for the
// given hosts; only those are sent to the daemon, which filters again.
func readCookies(path, format string, hosts []string) ([]cookiefile.Cookie, string, error) {
	var source io.Reader = os.Stdin
	if path != "-" {
		file, err := os.Open(path)
		if err != nil {
			return nil, "", err
		}
		defer file.Close()
		source = file
	}
	cookies, used, err := cookiefile.Read(source, format, hosts...)
	if err != nil {
		return nil, used, fmt.Errorf("cookie export: %w", err)
	}
	return cookies, used, nil
}

type startPause struct {
	provider string
	seconds  int
}

// pauseFlags collects repeated serve --pause PROVIDER=SECONDS values.
type pauseFlags []startPause

func (p *pauseFlags) String() string {
	parts := make([]string, len(*p))
	for i, sp := range *p {
		parts[i] = fmt.Sprintf("%s=%d", sp.provider, sp.seconds)
	}
	return strings.Join(parts, ",")
}

func (p *pauseFlags) Set(value string) error {
	name, raw, ok := strings.Cut(value, "=")
	if !ok || name == "" {
		return errors.New("want PROVIDER=SECONDS")
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 86400 {
		return errors.New("seconds must be 1-86400")
	}
	*p = append(*p, startPause{provider: name, seconds: n})
	return nil
}
