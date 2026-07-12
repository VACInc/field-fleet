//go:build !linux

package contracts

import (
	"errors"
	"os"
)

func openContractNoFollow(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("contract is not a regular non-symlink file")
	}
	return os.Open(path)
}
