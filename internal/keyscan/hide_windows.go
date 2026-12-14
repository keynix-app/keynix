//go:build windows

package keyscan

import (
	"os/exec"
	"syscall"
)

const createNoWindow = 0x08000000

// hideWindow stops gpg.exe from flashing a console window when started from the GUI.
func hideWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}
