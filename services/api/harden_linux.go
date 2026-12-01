//go:build linux

package main

import (
	"fmt"
	"syscall"
)

const prSetDumpable = 4 // PR_SET_DUMPABLE, linux/prctl.h

// hardenProcess keeps the token and session keys out of core dumps and away from same-user
// ptrace/proc readers (ADV-0043 1): RLIMIT_CORE 0 and PR_SET_DUMPABLE 0. Fails closed.
func hardenProcess() error {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("cannot disable core dumps: %w", err)
	}
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return fmt.Errorf("cannot mark the process non-dumpable: %w", errno)
	}
	return nil
}
