//go:build linux

package safety

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// writeIdentityNoReplace publishes fully written identity evidence without
// ever exposing a named partial file. An interrupted unnamed O_TMPFILE is
// reclaimed by the kernel; linkat is the single no-replace publication point.
func writeIdentityNoReplace(path string, raw []byte, mode os.FileMode) error {
	directoryPath := filepath.Dir(path)
	directoryFD, err := unix.Open(directoryPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("open identity directory: %w", err)
	}
	directory := os.NewFile(uintptr(directoryFD), directoryPath)
	defer directory.Close()

	temporaryFD, err := unix.Openat(directoryFD, ".", unix.O_WRONLY|unix.O_CLOEXEC|unix.O_TMPFILE, uint32(mode.Perm()))
	if err != nil {
		return fmt.Errorf("create unnamed identity file: %w", err)
	}
	temporary := os.NewFile(uintptr(temporaryFD), path)
	if err := temporary.Chmod(mode.Perm()); err != nil {
		temporary.Close()
		return fmt.Errorf("set identity file mode: %w", err)
	}
	if _, err := temporary.Write(raw); err != nil {
		temporary.Close()
		return fmt.Errorf("write identity file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return fmt.Errorf("sync identity file: %w", err)
	}
	linkErr := unix.Linkat(temporaryFD, "", directoryFD, filepath.Base(path), unix.AT_EMPTY_PATH)
	if errors.Is(linkErr, unix.ENOENT) || errors.Is(linkErr, unix.EPERM) {
		// AT_EMPTY_PATH normally requires CAP_DAC_READ_SEARCH. The procfs
		// descriptor link is the documented unprivileged O_TMPFILE path.
		descriptorPath := "/proc/self/fd/" + strconv.Itoa(temporaryFD)
		linkErr = unix.Linkat(unix.AT_FDCWD, descriptorPath, directoryFD, filepath.Base(path), unix.AT_SYMLINK_FOLLOW)
	}
	if linkErr != nil {
		temporary.Close()
		return fmt.Errorf("publish identity file: %w", linkErr)
	}
	closeErr := temporary.Close()
	syncErr := directory.Sync()
	return errors.Join(closeErr, syncErr)
}
