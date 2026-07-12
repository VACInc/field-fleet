//go:build !linux

package fleet

import (
	"errors"
	"os/exec"
)

func configureProcessGroup(_ *exec.Cmd) {}

func killProcessTree(cmd *exec.Cmd) error {
	return cmd.Process.Kill()
}

func cleanProcessGroup(_ *exec.Cmd) (bool, error) { return false, nil }

func platformRelease() string { return "unknown" }

func publishNoReplace(_, _ string) error {
	return errors.New("atomic no-replace publication requires Linux")
}
