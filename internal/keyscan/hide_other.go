//go:build !windows

package keyscan

import "os/exec"

func hideWindow(*exec.Cmd) {}
