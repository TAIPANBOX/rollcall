//go:build !unix

package config

import (
	"errors"
	"io/fs"
	"os"
)

// groupOf has no group to report where files have no unix owner.
func groupOf(fs.FileInfo) (int, bool) { return 0, false }

// ownerOf has no owner to report where files have no unix owner, so a CA file is refused.
func ownerOf(fs.FileInfo) (int, bool) { return 0, false }

// openNoFollow refuses: there is no O_NOFOLLOW to open a CA file with.
func openNoFollow(string) (*os.File, error) {
	return nil, errors.New("this system cannot open a file without following a link")
}
