//go:build !windows

package ghidra

import (
	"os"

	"golang.org/x/sys/unix"
)

// tryLock takes the file lock without waiting. Other processes and other handles are kept out.
func tryLock(f *os.File, exclusive bool) bool {
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	return unix.Flock(int(f.Fd()), how|unix.LOCK_NB) == nil
}
