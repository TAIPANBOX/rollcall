//go:build unix

package config

import (
	"io/fs"
	"os"
	"syscall"
)

// groupOf is the group that owns a file: the snapshot gets the run directory's group, which the
// init script sets to rollcall, so the daemon reads it through the group bit.
func groupOf(fi fs.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Gid), true
}

// ownerOf is the user that owns a file.
func ownerOf(fi fs.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// openNoFollow opens path for reading without following a final link (O_NOFOLLOW) and without
// waiting for a writer (O_NONBLOCK, which a FIFO would otherwise block on).
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
