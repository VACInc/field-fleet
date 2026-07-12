//go:build linux

package safety

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/VACInc/field-fleet/internal/config"
)

func TestHistoryCycleFIFOAndCorruptionFailClosed(t *testing.T) {
	t.Run("fifo", func(t *testing.T) {
		member := config.Member{ID: "stable", Track: "stable", StateDir: filepath.Join(t.TempDir(), "state", "stable")}
		if _, err := Enroll(member, time.Unix(10, 0)); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(member.StateDir, ".field-fleet", "history-cycles", "00000000000000000001.json")
		if err := syscall.Mkfifo(path, 0400); err != nil {
			t.Fatal(err)
		}
		if err := EnsureHistoryCycle(member, testHistoryCycleIntent(1)); err == nil || !strings.Contains(err.Error(), "unsafe") {
			t.Fatalf("FIFO anchor did not fail closed: %v", err)
		}
	})

	t.Run("whole chain", func(t *testing.T) {
		member := config.Member{ID: "stable", Track: "stable", StateDir: filepath.Join(t.TempDir(), "state", "stable")}
		if _, err := Enroll(member, time.Unix(10, 0)); err != nil {
			t.Fatal(err)
		}
		if err := EnsureHistoryCycle(member, testHistoryCycleIntent(1)); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(member.StateDir, ".field-fleet", "history-cycles", "00000000000000000001.json")
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.WriteString("corrupt"); err != nil {
			file.Close()
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if err := ValidateHistoryCycles(member, 1); err == nil {
			t.Fatal("corrupt anchor chain was accepted")
		}
	})
}
