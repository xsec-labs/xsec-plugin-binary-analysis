package ghidra

import (
	"os"

	"golang.org/x/sys/windows"
)

// tryLock takes the file lock without waiting. Other processes and other handles are kept out.
func tryLock(f *os.File, exclusive bool) bool {
	flags := uint32(windows.LOCKFILE_FAIL_IMMEDIATELY)
	if exclusive {
		flags |= windows.LOCKFILE_EXCLUSIVE_LOCK
	}
	return windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, &windows.Overlapped{}) == nil
}
