//go:build !linux

package safety

import (
	"errors"
	"os"
)

func writeIdentityNoReplace(_ string, _ []byte, _ os.FileMode) error {
	return errors.New("atomic identity publication requires Linux O_TMPFILE support")
}
