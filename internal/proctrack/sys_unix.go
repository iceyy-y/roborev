//go:build linux || darwin

package proctrack

import (
	"errors"
	"os/exec"
	"syscall"
)

const supported = true

func setProcessGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	cmd.SysProcAttr.Pgid = 0
}

// killGroup is a variable so tests can record which groups are signaled.
var killGroup = func(pgid int) error {
	return killGroupWith(pgid, syscall.Kill)
}

func killGroupWith(pgid int, kill func(int, syscall.Signal) error) error {
	err := kill(-pgid, syscall.SIGKILL)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	// macOS can report EPERM when the exited group leader is all that remains.
	if errors.Is(err, syscall.EPERM) && groupEmpty(pgid) {
		return nil
	}
	return err
}

// groupEmpty requires proof that no process belongs to pgid.
func groupEmpty(pgid int) bool {
	table, unreadable, err := readTable()
	if err != nil {
		return false
	}
	for _, proc := range table {
		if proc.PGID == pgid {
			return false
		}
	}
	for pid := range unreadable {
		group, err := syscall.Getpgid(pid)
		if errors.Is(err, syscall.ESRCH) {
			continue
		}
		if err != nil || group == pgid {
			return false
		}
	}
	return true
}
