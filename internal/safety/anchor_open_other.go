//go:build !linux

package safety

import (
	"errors"
	"os"
)

func openIdentityNoFollow(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("history cycle anchor is not a regular non-symlink file")
	}
	return os.Open(path)
}
