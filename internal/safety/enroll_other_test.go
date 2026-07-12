//go:build !linux

package safety

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VACInc/field-fleet/internal/config"
)

func TestNonLinuxEnrollmentFailsBeforeMutation(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state", "stable")
	member := config.Member{ID: "stable", Track: "stable", StateDir: stateDir}
	if _, err := Enroll(member, time.Unix(10, 0)); err == nil || !strings.Contains(err.Error(), "requires Linux") {
		t.Fatalf("non-Linux enrollment did not fail closed: %v", err)
	}
	if _, err := os.Lstat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("failed enrollment mutated state: %v", err)
	}
}
