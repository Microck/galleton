//go:build !windows

package launch

import (
	"os/exec"
	"syscall"
)

// detach lets the daemon outlive the terminal and the program that started it.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

func hideWindow(*exec.Cmd) {}
