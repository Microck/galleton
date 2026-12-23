package launch

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Microck/galleton/internal/core"
)

// The service is optional. It keeps the shared daemon running from login on, so
// that sessions are renewed while no program is in use. There is one per user.

const (
	unitName = "galleton.service"
	agent    = "local.galleton"
	taskName = "Galleton"
)

// serviceFile is what marks the service as installed. On Windows, where the task
// scheduler keeps the definition, it is only a marker.
func serviceFile() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	switch runtime.GOOS {
	case "linux":
		config := os.Getenv("XDG_CONFIG_HOME")
		if config == "" {
			config = filepath.Join(home, ".config")
		}
		return filepath.Join(config, "systemd", "user", unitName), nil
	case "darwin":
		return filepath.Join(home, "Library", "LaunchAgents", agent+".plist"), nil
	case "windows":
		config, err := os.UserConfigDir()
		return filepath.Join(config, "galleton-service.txt"), err
	}
	return "", fmt.Errorf("services are not supported on %s; run galleton serve with your own supervisor", runtime.GOOS)
}

func definition(dir string) string {
	exe := Executable(dir)
	switch runtime.GOOS {
	case "linux":
		return `[Unit]
Description=Keeps saved logins alive (Galleton)

[Service]
ExecStart=` + systemdQuote(exe) + ` serve --dir ` + systemdQuote(dir) + ` --listen 127.0.0.1:0 --managed
Restart=on-failure
RestartSec=10
TimeoutStopSec=330
NoNewPrivileges=yes
UMask=0077

[Install]
WantedBy=default.target
`
	case "darwin":
		return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>` + agent + `</string>
<key>ProgramArguments</key><array>
<string>` + xmlText(exe) + `</string><string>serve</string>
<string>--dir</string><string>` + xmlText(dir) + `</string>
<string>--listen</string><string>127.0.0.1:0</string>
<string>--managed</string>
</array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>ThrottleInterval</key><integer>10</integer>
<key>ExitTimeOut</key><integer>330</integer>
<key>StandardErrorPath</key><string>` + xmlText(filepath.Join(dir, "daemon.log")) + `</string>
</dict></plist>
`
	}
	return directoryIn(dir)
}

func systemdQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(s) + `"`
}
func xmlText(s string) string {
	var out strings.Builder
	_ = xml.EscapeText(&out, []byte(s))
	return out.String()
}

// serviceInstalled reports whether the service runs this directory's daemon.
func serviceInstalled(dir string) bool {
	path, err := serviceFile()
	if err != nil {
		return false
	}
	raw, err := os.ReadFile(path)
	return err == nil && strings.Contains(string(raw), directoryIn(dir))
}

// directoryIn is how a definition names its state directory. The rest may
// differ, as another version may have written it.
func directoryIn(dir string) string {
	switch runtime.GOOS {
	case "linux":
		return " --dir " + systemdQuote(dir) + " "
	case "darwin":
		return "<string>" + xmlText(dir) + "</string>"
	}
	return dir + "\n"
}

var errOtherDirectory = errors.New("the service belongs to another state directory; pass it with --dir")

func run(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	hideWindow(cmd)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func agentDomain() string { return fmt.Sprintf("gui/%d", os.Getuid()) }

func startService(ctx context.Context) error {
	switch runtime.GOOS {
	case "linux":
		return run(ctx, "systemctl", "--user", "start", unitName)
	case "darwin":
		return run(ctx, "launchctl", "kickstart", agentDomain()+"/"+agent)
	}
	return run(ctx, "schtasks", "/Run", "/TN", taskName)
}

// The task's defaults would end it after three days, or as soon as a laptop is
// unplugged. Without conhost --headless a console window would stay open. The
// second trigger brings a crashed daemon back: the scheduler's own restarts only
// cover a task that fails to start.
const registerTask = `$ErrorActionPreference = 'Stop'
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$task = @{
  TaskName = 'Galleton'
  Action = New-ScheduledTaskAction -Execute conhost.exe -Argument ('--headless "{0}" serve --dir "{1}" --listen 127.0.0.1:0 --managed' -f $env:GALLETON_TASK_EXE, $env:GALLETON_TASK_DIR)
  Trigger = @((New-ScheduledTaskTrigger -AtLogOn -User $user), (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(15) -RepetitionInterval (New-TimeSpan -Minutes 15)))
  Principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
  Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
}
Register-ScheduledTask @task -Force | Out-Null`

func registerService(ctx context.Context, dir, path string) error {
	switch runtime.GOOS {
	case "linux":
		if err := run(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
			return err
		}
		return run(ctx, "systemctl", "--user", "enable", unitName)
	case "darwin":
		_ = bootout(ctx)
		return run(ctx, "launchctl", "bootstrap", agentDomain(), path)
	}
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", registerTask)
	cmd.Env = append(os.Environ(), "GALLETON_TASK_EXE="+Executable(dir), "GALLETON_TASK_DIR="+dir)
	hideWindow(cmd)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("could not register the scheduled task: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// bootout waits until launchd forgot the agent, which it does in the background.
// Until then the agent cannot be loaded again.
func bootout(ctx context.Context) error {
	err := run(ctx, "launchctl", "bootout", agentDomain()+"/"+agent)
	for run(ctx, "launchctl", "print", agentDomain()+"/"+agent) == nil && pause(ctx) {
	}
	return err
}

func unregisterService(ctx context.Context) error {
	switch runtime.GOOS {
	case "linux":
		return run(ctx, "systemctl", "--user", "disable", unitName)
	case "darwin":
		return bootout(ctx)
	}
	return run(ctx, "schtasks", "/Delete", "/TN", taskName, "/F")
}

// InstallService keeps the directory's daemon running from login on. Repeating
// it is safe.
func InstallService(ctx context.Context, dir string) (Endpoint, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*startupLimit)
	defer cancel()
	path, err := serviceFile()
	if err != nil {
		return Endpoint{}, err
	}
	l, err := lock(ctx, dir)
	if err != nil {
		return Endpoint{}, err
	}
	defer l.unlock()
	if _, err := os.Stat(path); err == nil && !serviceInstalled(l.dir) {
		return Endpoint{}, errOtherDirectory
	}
	if os.Getenv("GALLETON_MASTER_KEY") != "" {
		return Endpoint{}, errors.New("the service would not have the GALLETON_MASTER_KEY of this shell; run galleton serve with your own supervisor")
	}
	// Proves that the daemon works here before the system is told to run it.
	ep, err := l.up(ctx, time.Minute)
	if err != nil {
		return ep, err
	}
	if err := l.stop(ctx); err != nil {
		return ep, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return ep, err
	}
	if err := core.AtomicWrite(path, []byte(definition(l.dir))); err != nil {
		return ep, err
	}
	if err = registerService(ctx, l.dir, path); err == nil {
		ep, err = l.up(ctx, time.Minute)
	}
	if err != nil {
		undo, cancel := context.WithTimeout(context.WithoutCancel(ctx), startupLimit)
		defer cancel()
		_ = unregisterService(undo)
		return ep, errors.Join(err, os.Remove(path))
	}
	return ep, nil
}

// RemoveService stops the service and its daemon. Saved sessions stay.
func RemoveService(ctx context.Context, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*startupLimit)
	defer cancel()
	path, err := serviceFile()
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil
	}
	l, err := lock(ctx, dir)
	if err != nil {
		return err
	}
	defer l.unlock()
	if !serviceInstalled(l.dir) {
		return errOtherDirectory
	}
	if err := l.stop(ctx); err != nil {
		return err
	}
	if err := unregisterService(ctx); err != nil {
		return err
	}
	return os.Remove(path)
}

// ServiceInstalled is what galleton service status reports.
func ServiceInstalled(dir string) bool {
	dir, err := filepath.Abs(dir)
	return err == nil && serviceInstalled(dir)
}

// stop asks the daemon to finish and waits until it let go of the directory.
func (l *launcher) stop(ctx context.Context) error {
	asked := false
	for {
		running, err := core.Running(l.dir)
		if err != nil || !running {
			return err
		}
		if _, c, err := Find(ctx, l.dir); err == nil && !asked {
			asked = c.Shutdown(ctx) == nil
		}
		if !pause(ctx) {
			return errors.New("the running daemon did not stop in time")
		}
	}
}
