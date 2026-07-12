//go:build linux

package contracts

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestValidateFileRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "contract.json")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateFile("kova.report.v1", path); err == nil || !strings.Contains(err.Error(), "not a regular") {
		t.Fatalf("FIFO contract was accepted: %v", err)
	}
}
