package safety

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VACInc/field-fleet/internal/config"
)

func TestRejectsOverlappingPaths(t *testing.T) {
	root := t.TempDir()
	c := &config.Config{ArtifactRoot: filepath.Join(root, "evidence"), Members: []config.Member{{ID: "stable", StateDir: filepath.Join(root, "evidence", "state")}}}
	if err := ValidatePaths(c); err == nil {
		t.Fatal("expected overlap rejection")
	}
}

func TestRejectsBroadAncestorPath(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	c := &config.Config{ArtifactRoot: filepath.Dir(cwd), Members: []config.Member{{ID: "stable", StateDir: filepath.Join(t.TempDir(), "state", "stable")}}}
	if err := ValidatePaths(c); err == nil {
		t.Fatal("expected dangerous ancestor rejection")
	}
}

func TestRejectsSymlinkedPath(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.Mkdir(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatal(err)
	}
	c := &config.Config{ArtifactRoot: filepath.Join(root, "artifacts"), Members: []config.Member{{ID: "stable", StateDir: filepath.Join(link, "state")}}}
	if err := ValidatePaths(c); err == nil {
		t.Fatal("expected symlink rejection")
	}
}

func TestFingerprintRejectsStateSymlink(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "data"), []byte("state"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "data"), filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := Fingerprint(root); err == nil {
		t.Fatal("expected state symlink rejection")
	}
}

func TestStateFingerprintIgnoresDirectorySizeButRejectsUnknownMetadata(t *testing.T) {
	member := config.Member{ID: "stable", Track: "stable", StateDir: filepath.Join(t.TempDir(), "state", "stable")}
	enrollment, err := Enroll(member, time.Unix(10, 0))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := StateFingerprint(member.StateDir); err != nil || got != enrollment.BaselineFingerprint {
		t.Fatalf("enrollment metadata changed baseline fingerprint: got=%s want=%s err=%v", got, enrollment.BaselineFingerprint, err)
	}
	if err := os.Symlink(filepath.Join(member.StateDir, "outside"), filepath.Join(member.StateDir, ".field-fleet", "unexpected")); err != nil {
		t.Fatal(err)
	}
	if _, err := StateFingerprint(member.StateDir); err == nil || !strings.Contains(err.Error(), "unexpected entry") {
		t.Fatalf("unknown metadata entry was excluded: %v", err)
	}
}

func TestFingerprintDistinguishesEmptyFileFromDirectory(t *testing.T) {
	fileRoot := t.TempDir()
	directoryRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(fileRoot, "entry"), nil, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(directoryRoot, "entry"), 0700); err != nil {
		t.Fatal(err)
	}

	fileFingerprint, err := Fingerprint(fileRoot)
	if err != nil {
		t.Fatal(err)
	}
	directoryFingerprint, err := Fingerprint(directoryRoot)
	if err != nil {
		t.Fatal(err)
	}
	if fileFingerprint == directoryFingerprint {
		t.Fatal("empty file and directory produced the same fingerprint")
	}
}

func TestEnsureDirRejectsWithoutChangingExistingPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing")
	if err := os.Mkdir(path, 0750); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDir(path, 0700); err == nil {
		t.Fatal("expected existing permission rejection")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0750 {
		t.Fatalf("existing permissions were mutated: %04o", info.Mode().Perm())
	}
}

func TestEnrollmentIsStableAndAppendOnly(t *testing.T) {
	root := t.TempDir()
	member := config.Member{ID: "stable", Track: "stable", StateDir: filepath.Join(root, "state", "stable")}
	first, err := Enroll(member, time.Unix(10, 0))
	if err != nil {
		t.Fatal(err)
	}
	markerPath := filepath.Join(member.StateDir, ".field-fleet", "enrollment.jsonl")
	canaryPath := filepath.Join(member.StateDir, ".field-fleet", "canary.json")
	markerBefore, err := os.ReadFile(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	canaryBefore, err := os.ReadFile(canaryPath)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Enroll(member, time.Unix(20, 0))
	if err != nil {
		t.Fatal(err)
	}
	markerAfter, _ := os.ReadFile(markerPath)
	canaryAfter, _ := os.ReadFile(canaryPath)
	if !bytes.Equal(markerBefore, markerAfter) || !bytes.Equal(canaryBefore, canaryAfter) {
		t.Fatal("re-enrollment changed immutable enrollment evidence")
	}
	if first.CanaryHash != second.CanaryHash || first.StateDirHash != second.StateDirHash {
		t.Fatal("re-enrollment identity changed")
	}
	if first.EnrolledAt != second.EnrolledAt {
		t.Fatal("re-enrollment did not return the original append-only record")
	}
	if _, err := VerifyEnrollment(member); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyEnrollmentRejectsPublicMetadataDirectory(t *testing.T) {
	member := config.Member{ID: "stable", Track: "stable", StateDir: filepath.Join(t.TempDir(), "state", "stable")}
	if _, err := Enroll(member, time.Unix(10, 0)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(member.StateDir, ".field-fleet"), 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEnrollment(member); err == nil || !strings.Contains(err.Error(), "metadata directory") {
		t.Fatalf("public metadata directory was accepted: %v", err)
	}
}

func TestEnrollmentRecoversAtomicCanaryWithoutMarker(t *testing.T) {
	member := config.Member{ID: "stable", Track: "stable", StateDir: filepath.Join(t.TempDir(), "state", "stable")}
	canary := stageInterruptedEnrollment(t, member, time.Unix(10, 0))
	recovered, err := Enroll(member, time.Unix(20, 0))
	if err != nil {
		t.Fatal(err)
	}
	if recovered.EnrolledAt != canary.CreatedAt || recovered.BaselineFingerprint != canary.BaselineFingerprint {
		t.Fatalf("recovered enrollment did not preserve atomic intent: %+v", recovered)
	}
}

func TestEnrollmentDoesNotRecoverMissingOrPartialMarkerAfterHistory(t *testing.T) {
	t.Run("history exists", func(t *testing.T) {
		member := config.Member{ID: "stable", Track: "stable", StateDir: filepath.Join(t.TempDir(), "state", "stable")}
		stageInterruptedEnrollment(t, member, time.Unix(10, 0))
		if err := EnsureHistoryCycle(member, testHistoryCycleIntent(1)); err != nil {
			t.Fatal(err)
		}
		if _, err := Enroll(member, time.Unix(20, 0)); err == nil || !strings.Contains(err.Error(), "marker is missing after cycle history") {
			t.Fatalf("lost marker was silently recreated: %v", err)
		}
	})

	t.Run("empty marker", func(t *testing.T) {
		member := config.Member{ID: "stable", Track: "stable", StateDir: filepath.Join(t.TempDir(), "state", "stable")}
		stageInterruptedEnrollment(t, member, time.Unix(10, 0))
		markerPath := filepath.Join(member.StateDir, ".field-fleet", "enrollment.jsonl")
		if err := os.WriteFile(markerPath, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Enroll(member, time.Unix(20, 0)); err == nil || !strings.Contains(err.Error(), "exactly one record") {
			t.Fatalf("partial marker was silently accepted: %v", err)
		}
	})
}

func stageInterruptedEnrollment(t *testing.T, member config.Member, now time.Time) Canary {
	t.Helper()
	if err := EnsureDir(member.StateDir, 0700); err != nil {
		t.Fatal(err)
	}
	metaDir := filepath.Join(member.StateDir, ".field-fleet")
	if err := EnsureDir(metaDir, 0700); err != nil {
		t.Fatal(err)
	}
	lock, err := AcquireMemberLock(member.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureDir(filepath.Join(metaDir, "history-cycles"), 0700); err != nil {
		lock.Close()
		t.Fatal(err)
	}
	baseline, err := StateFingerprint(member.StateDir)
	if err != nil {
		lock.Close()
		t.Fatal(err)
	}
	canary, _, err := createCanary(filepath.Join(metaDir, "canary.json"), member, now, baseline)
	closeErr := lock.Close()
	if err != nil {
		t.Fatal(err)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	return canary
}

func testHistoryCycleIntent(cycle int) HistoryCycleIntent {
	return HistoryCycleIntent{
		Cycle:             cycle,
		BeforeFingerprint: strings.Repeat("0", 64),
		RunPath:           filepath.ToSlash(filepath.Join("runs", "stable", fmt.Sprintf("cycle-%06d", cycle))),
		RecordedAt:        time.Unix(int64(cycle), 0).UTC().Format(time.RFC3339Nano),
	}
}

func TestMemberLockIsAuthoritativeAcrossArtifactRoots(t *testing.T) {
	member := config.Member{ID: "stable", Track: "stable", StateDir: filepath.Join(t.TempDir(), "state", "stable")}
	if _, err := Enroll(member, time.Unix(10, 0)); err != nil {
		t.Fatal(err)
	}
	first, err := AcquireMemberLock(member.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if second, err := AcquireMemberLock(member.StateDir); err == nil {
		second.Close()
		t.Fatal("expected member-scoped lock contention")
	}
}

func TestHeldLockDetectsPathReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "locks", "member.lock")
	lock, err := AcquireLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := os.Rename(path, path+".displaced"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := lock.VerifyPath(); err == nil || !strings.Contains(err.Error(), "path changed") {
		t.Fatalf("replaced lock path was accepted: %v", err)
	}
}
