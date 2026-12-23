//go:build windows

package client

import (
	"os/exec"
	"syscall"
)

// hideWindow keeps programs without a console from flashing one.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
}
