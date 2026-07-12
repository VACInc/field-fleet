package safety

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/VACInc/field-fleet/internal/config"
)

const canarySchema = "fieldfleet.canary.v2"
const historyCycleSchema = "fieldfleet.historyCycle.v2"
const maxIdentityBytes = 16 << 10

type Canary struct {
	SchemaVersion       string `json:"schemaVersion"`
	MemberID            string `json:"memberId"`
	Track               string `json:"track"`
	CreatedAt           string `json:"createdAt"`
	Nonce               string `json:"nonce"`
	BaselineFingerprint string `json:"baselineFingerprint"`
}

type Enrollment struct {
	SchemaVersion       string `json:"schemaVersion"`
	MemberID            string `json:"memberId"`
	Track               string `json:"track"`
	StateDirHash        string `json:"stateDirHash"`
	CanaryHash          string `json:"canaryHash"`
	BaselineFingerprint string `json:"baselineFingerprint"`
	EnrolledAt          string `json:"enrolledAt"`
}

type historyCycle struct {
	SchemaVersion     string `json:"schemaVersion"`
	MemberID          string `json:"memberId"`
	Cycle             int    `json:"cycle"`
	BeforeFingerprint string `json:"beforeFingerprint"`
	RunPath           string `json:"runPath"`
	RecordedAt        string `json:"recordedAt"`
	ReportFormat      string `json:"reportFormat,omitempty"`
}

type HistoryCycleIntent struct {
	Cycle             int
	BeforeFingerprint string
	RunPath           string
	RecordedAt        string
	ReportFormat      string
}

func ValidatePaths(c *config.Config) error {
	paths := []struct {
		name string
		path string
	}{{"artifactRoot", c.ArtifactRoot}}
	for _, member := range c.Members {
		paths = append(paths, struct{ name, path string }{"stateDir " + member.ID, member.StateDir})
	}
	for _, item := range paths {
		if err := validatePath(item.path); err != nil {
			return fmt.Errorf("%s: %w", item.name, err)
		}
	}
	for i := range paths {
		for j := i + 1; j < len(paths); j++ {
			if overlaps(paths[i].path, paths[j].path) {
				return fmt.Errorf("unsafe overlapping paths: %s and %s", paths[i].name, paths[j].name)
			}
		}
	}
	return nil
}

func validatePath(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("path is not absolute")
	}
	clean := filepath.Clean(path)
	home, _ := os.UserHomeDir()
	cwd, _ := os.Getwd()
	for _, dangerous := range []string{"/", filepath.Clean(home), filepath.Clean(cwd), os.TempDir()} {
		if clean == dangerous {
			return fmt.Errorf("dangerous root %q", clean)
		}
	}
	for _, protected := range []string{filepath.Clean(home), filepath.Clean(cwd)} {
		relToProtected, relErr := filepath.Rel(clean, protected)
		if relErr == nil && relToProtected != ".." && !strings.HasPrefix(relToProtected, ".."+string(filepath.Separator)) {
			return fmt.Errorf("path %q is a dangerous ancestor of %q", clean, protected)
		}
	}
	volume := filepath.VolumeName(clean) + string(filepath.Separator)
	rel, err := filepath.Rel(volume, clean)
	if err != nil || rel == "." || len(strings.Split(rel, string(filepath.Separator))) < 3 {
		return fmt.Errorf("path %q is too broad", clean)
	}
	return rejectSymlinkComponents(clean)
}

func rejectSymlinkComponents(path string) error {
	clean := filepath.Clean(path)
	volume := filepath.VolumeName(clean) + string(filepath.Separator)
	rel, err := filepath.Rel(volume, clean)
	if err != nil {
		return err
	}
	current := volume
	for _, component := range strings.Split(rel, string(filepath.Separator)) {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink component %q", current)
		}
		if !info.IsDir() {
			return fmt.Errorf("non-directory path component %q", current)
		}
	}
	return nil
}

func overlaps(a, b string) bool {
	a = filepath.Clean(a)
	b = filepath.Clean(b)
	if a == b {
		return true
	}
	rel, err := filepath.Rel(a, b)
	if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return true
	}
	rel, err = filepath.Rel(b, a)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func EnsureDir(path string, mode os.FileMode) error {
	if err := rejectSymlinkComponents(path); err != nil {
		return err
	}
	_, beforeErr := os.Lstat(path)
	existed := beforeErr == nil
	if beforeErr != nil && !errors.Is(beforeErr, os.ErrNotExist) {
		return beforeErr
	}
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%q is not a real directory", path)
	}
	if existed {
		if info.Mode().Perm() != mode {
			return fmt.Errorf("unsafe permissions on existing directory %q: got %04o, want %04o", path, info.Mode().Perm(), mode)
		}
		return nil
	}
	return os.Chmod(path, mode)
}

func Fingerprint(root string) (string, error) {
	return fingerprint(root, false)
}

func StateFingerprint(root string) (string, error) {
	return fingerprint(root, true)
}

func fingerprint(root string, excludeFleetMetadata bool) (string, error) {
	if err := rejectSymlinkComponents(root); err != nil {
		return "", err
	}
	var paths []string
	metadataDir := filepath.Join(root, ".field-fleet")
	historyCyclesDir := filepath.Join(metadataDir, "history-cycles")
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if excludeFleetMetadata {
			if path == metadataDir {
				if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
					return errors.New("field fleet metadata path is not a directory")
				}
				return nil
			}
			if strings.HasPrefix(path, metadataDir+string(filepath.Separator)) && path != historyCyclesDir && !strings.HasPrefix(path, historyCyclesDir+string(filepath.Separator)) {
				relative, relErr := filepath.Rel(metadataDir, path)
				if relErr != nil {
					return relErr
				}
				switch relative {
				case "canary.json", "enrollment.jsonl", "run.lock":
					if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
						return fmt.Errorf("field fleet metadata contains an unsafe entry %q", path)
					}
					return nil
				default:
					return fmt.Errorf("field fleet metadata contains an unexpected entry %q", path)
				}
			}
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("state contains symlink %q", path)
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("state contains unsupported file %q", path)
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(paths)
	h := sha256.New()
	h.Write([]byte("fieldfleet.stateFingerprint.v2\x00"))
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err != nil {
			return "", err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return "", err
		}
		entrySize := info.Size()
		entryType := "file"
		if info.IsDir() {
			entrySize = 0
			entryType = "directory"
		}
		fmt.Fprintf(h, "%s\x00%s\x00%o\x00%d\x00", filepath.ToSlash(rel), entryType, info.Mode().Perm(), entrySize)
		if info.Mode().IsRegular() {
			f, err := os.Open(path)
			if err != nil {
				return "", err
			}
			_, copyErr := io.Copy(h, f)
			closeErr := f.Close()
			if copyErr != nil {
				return "", copyErr
			}
			if closeErr != nil {
				return "", closeErr
			}
		}
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type Lock struct {
	file *os.File
	path string
}

func AcquireLock(path string) (*Lock, error) {
	if err := EnsureDir(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if err := requirePrivateRegularOrMissing(path, 0600); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("member is locked: %w", err)
	}
	lock := &Lock{file: f, path: filepath.Clean(path)}
	if err := lock.VerifyPath(); err != nil {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
		return nil, err
	}
	return lock, nil
}

func (l *Lock) VerifyPath() error {
	if l == nil || l.file == nil || l.path == "" {
		return errors.New("lock is not held")
	}
	heldInfo, err := l.file.Stat()
	if err != nil {
		return fmt.Errorf("inspect held lock: %w", err)
	}
	pathInfo, err := os.Lstat(l.path)
	if err != nil || !pathInfo.Mode().IsRegular() || pathInfo.Mode()&os.ModeSymlink != 0 || pathInfo.Mode().Perm() != 0600 || !os.SameFile(heldInfo, pathInfo) {
		return errors.New("authoritative lock path changed while held")
	}
	return nil
}

func (l *Lock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	unlockErr := syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	closeErr := l.file.Close()
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}

func Enroll(member config.Member, now time.Time) (Enrollment, error) {
	if runtime.GOOS != "linux" {
		return Enrollment{}, errors.New("Field Fleet enrollment requires Linux atomic identity publication")
	}
	if err := EnsureDir(member.StateDir, 0700); err != nil {
		return Enrollment{}, err
	}
	metaDir := filepath.Join(member.StateDir, ".field-fleet")
	if err := EnsureDir(metaDir, 0700); err != nil {
		return Enrollment{}, err
	}
	lock, err := AcquireMemberLock(member.StateDir)
	if err != nil {
		return Enrollment{}, err
	}
	defer lock.Close()
	canaryPath := filepath.Join(metaDir, "canary.json")
	if err := requirePrivateRegularOrMissing(canaryPath, 0400); err != nil {
		return Enrollment{}, err
	}
	_, canaryErr := os.Lstat(canaryPath)
	canaryExists := canaryErr == nil
	if canaryErr != nil && !errors.Is(canaryErr, os.ErrNotExist) {
		return Enrollment{}, canaryErr
	}
	historyCyclesDir := filepath.Join(metaDir, "history-cycles")
	if !canaryExists {
		if err := EnsureDir(historyCyclesDir, 0700); err != nil {
			return Enrollment{}, err
		}
		entries, err := os.ReadDir(historyCyclesDir)
		if err != nil {
			return Enrollment{}, err
		}
		if len(entries) != 0 {
			return Enrollment{}, errors.New("history cycle anchors predate enrollment")
		}
	} else if err := requirePrivateDirectory(historyCyclesDir, 0700); err != nil {
		return Enrollment{}, errors.New("history cycle anchors are missing or unsafe")
	}

	var canary Canary
	var raw []byte
	if canaryExists {
		canary, raw, err = loadCanary(canaryPath)
	} else {
		baselineFingerprint, fingerprintErr := StateFingerprint(member.StateDir)
		if fingerprintErr != nil {
			return Enrollment{}, fingerprintErr
		}
		canary, raw, err = createCanary(canaryPath, member, now, baselineFingerprint)
	}
	if err != nil {
		return Enrollment{}, err
	}
	if canary.MemberID != member.ID || canary.Track != member.Track {
		return Enrollment{}, errors.New("immutable canary identity does not match configuration")
	}

	hash := sha256.Sum256(raw)
	pathHash := sha256.Sum256([]byte(filepath.Clean(member.StateDir)))
	enrollment := Enrollment{
		SchemaVersion:       "fieldfleet.enrollment.v1",
		MemberID:            member.ID,
		Track:               member.Track,
		StateDirHash:        hex.EncodeToString(pathHash[:]),
		CanaryHash:          hex.EncodeToString(hash[:]),
		BaselineFingerprint: canary.BaselineFingerprint,
		EnrolledAt:          canary.CreatedAt,
	}
	markerPath := filepath.Join(metaDir, "enrollment.jsonl")
	if err := requirePrivateRegularOrMissing(markerPath, 0600); err != nil {
		return Enrollment{}, err
	}
	_, markerErr := os.Lstat(markerPath)
	markerMissing := errors.Is(markerErr, os.ErrNotExist)
	if markerErr != nil && !markerMissing {
		return Enrollment{}, markerErr
	}
	if markerMissing {
		entries, readErr := os.ReadDir(historyCyclesDir)
		if readErr != nil {
			return Enrollment{}, readErr
		}
		if len(entries) != 0 {
			return Enrollment{}, errors.New("append-only enrollment marker is missing after cycle history began")
		}
		currentFingerprint, fingerprintErr := StateFingerprint(member.StateDir)
		if fingerprintErr != nil {
			return Enrollment{}, fingerprintErr
		}
		if currentFingerprint != canary.BaselineFingerprint {
			return Enrollment{}, errors.New("state changed before interrupted enrollment could recover")
		}
	}
	recorded, err := validateEnrollmentMarker(markerPath, enrollment, markerMissing)
	if err != nil {
		return Enrollment{}, err
	}
	return recorded, nil
}

func loadCanary(path string) (Canary, []byte, error) {
	if err := requirePrivateRegularOrMissing(path, 0400); err != nil {
		return Canary{}, nil, err
	}
	file, err := openIdentityNoFollow(path)
	if err != nil {
		return Canary{}, nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxIdentityBytes+1))
	if err != nil || len(raw) > maxIdentityBytes {
		return Canary{}, nil, errors.New("immutable canary is unreadable")
	}
	var canary Canary
	if json.Unmarshal(raw, &canary) != nil || !validCanary(canary) {
		return Canary{}, nil, errors.New("immutable canary is corrupt")
	}
	canonical, _ := json.Marshal(canary)
	canonical = append(canonical, '\n')
	if !bytes.Equal(raw, canonical) {
		return Canary{}, nil, errors.New("immutable canary is noncanonical")
	}
	return canary, raw, nil
}

func createCanary(path string, member config.Member, now time.Time, baselineFingerprint string) (Canary, []byte, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return Canary{}, nil, fmt.Errorf("generate canary nonce: %w", err)
	}
	canary := Canary{SchemaVersion: canarySchema, MemberID: member.ID, Track: member.Track, CreatedAt: now.UTC().Format(time.RFC3339Nano), Nonce: hex.EncodeToString(nonce), BaselineFingerprint: baselineFingerprint}
	raw, _ := json.Marshal(canary)
	raw = append(raw, '\n')
	if err := writeIdentityNoReplace(path, raw, 0400); err != nil {
		return Canary{}, nil, fmt.Errorf("publish immutable canary: %w", err)
	}
	return canary, raw, nil
}

func validateEnrollmentMarker(path string, expected Enrollment, allowCreate bool) (Enrollment, error) {
	if err := requirePrivateRegularOrMissing(path, 0600); err != nil {
		return Enrollment{}, err
	}
	f, err := openIdentityNoFollow(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || !allowCreate {
			return Enrollment{}, errors.New("append-only enrollment marker is missing or unsafe")
		}
		raw, _ := json.Marshal(expected)
		raw = append(raw, '\n')
		if err := writeIdentityNoReplace(path, raw, 0600); err != nil {
			if errors.Is(err, os.ErrExist) {
				return validateEnrollmentMarker(path, expected, false)
			}
			return Enrollment{}, err
		}
		return expected, nil
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	count := 0
	var recorded Enrollment
	for scanner.Scan() {
		count++
		var got Enrollment
		if err := json.Unmarshal(scanner.Bytes(), &got); err != nil {
			return Enrollment{}, errors.New("append-only enrollment marker is corrupt")
		}
		canonical, _ := json.Marshal(got)
		if !bytes.Equal(scanner.Bytes(), canonical) {
			return Enrollment{}, errors.New("append-only enrollment marker is noncanonical")
		}
		if _, err := time.Parse(time.RFC3339Nano, got.EnrolledAt); err != nil || got != expected {
			return Enrollment{}, errors.New("append-only enrollment marker conflicts with configuration or canary")
		}
		recorded = got
	}
	if err := scanner.Err(); err != nil {
		return Enrollment{}, err
	}
	if count != 1 {
		return Enrollment{}, errors.New("append-only enrollment marker must contain exactly one record")
	}
	return recorded, nil
}

func VerifyEnrollment(member config.Member) (Enrollment, error) {
	metaDir := filepath.Join(member.StateDir, ".field-fleet")
	if err := requirePrivateDirectory(metaDir, 0700); err != nil {
		return Enrollment{}, errors.New("member metadata directory is missing or unsafe")
	}
	if err := requirePrivateDirectory(filepath.Join(metaDir, "history-cycles"), 0700); err != nil {
		return Enrollment{}, errors.New("history cycle anchors are missing or unsafe")
	}
	canaryPath := filepath.Join(metaDir, "canary.json")
	canary, raw, err := loadCanary(canaryPath)
	if err != nil {
		return Enrollment{}, errors.New("member is not enrolled")
	}
	if canary.MemberID != member.ID || canary.Track != member.Track {
		return Enrollment{}, errors.New("immutable canary validation failed")
	}
	canaryHash := sha256.Sum256(raw)
	pathHash := sha256.Sum256([]byte(filepath.Clean(member.StateDir)))
	expected := Enrollment{SchemaVersion: "fieldfleet.enrollment.v1", MemberID: member.ID, Track: member.Track, StateDirHash: hex.EncodeToString(pathHash[:]), CanaryHash: hex.EncodeToString(canaryHash[:]), BaselineFingerprint: canary.BaselineFingerprint, EnrolledAt: canary.CreatedAt}
	markerPath := filepath.Join(metaDir, "enrollment.jsonl")
	got, err := validateEnrollmentMarker(markerPath, expected, false)
	if err != nil {
		return Enrollment{}, errors.New("member enrollment marker validation failed")
	}
	return got, nil
}

func EnsureHistoryCycle(member config.Member, intent HistoryCycleIntent) error {
	if err := validateHistoryCycleIntent(intent); err != nil {
		return err
	}
	directory := filepath.Join(member.StateDir, ".field-fleet", "history-cycles")
	if err := requirePrivateDirectory(directory, 0700); err != nil {
		return errors.New("history cycle anchor directory is missing or unsafe")
	}
	path := filepath.Join(directory, fmt.Sprintf("%020d.json", intent.Cycle))
	want := persistedHistoryCycle(member.ID, intent)
	if _, err := os.Lstat(path); err == nil {
		got, loadErr := loadHistoryCycleFile(path, member.ID, intent.Cycle)
		if loadErr != nil {
			return loadErr
		}
		if got != intent {
			return errors.New("history cycle anchor conflicts with pending intent")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	raw, _ := json.Marshal(want)
	raw = append(raw, '\n')
	if err := writeIdentityNoReplace(path, raw, 0400); err != nil {
		if errors.Is(err, os.ErrExist) {
			got, loadErr := loadHistoryCycleFile(path, member.ID, intent.Cycle)
			if loadErr != nil {
				return loadErr
			}
			if got != intent {
				return errors.New("history cycle anchor conflicts with pending intent")
			}
			return nil
		}
		return err
	}
	return nil
}

func ValidateHistoryCycles(member config.Member, expected int) error {
	if expected < 0 {
		return errors.New("expected history cycle count is invalid")
	}
	intents, err := ReadHistoryCycles(member)
	if err != nil {
		return err
	}
	if len(intents) != expected {
		return errors.New("history cycle anchor set does not match evidence history")
	}
	return nil
}

func ReadHistoryCycles(member config.Member) ([]HistoryCycleIntent, error) {
	directory := filepath.Join(member.StateDir, ".field-fleet", "history-cycles")
	if err := requirePrivateDirectory(directory, 0700); err != nil {
		return nil, errors.New("history cycle anchor directory is missing or unsafe")
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	intents := make([]HistoryCycleIntent, 0, len(entries))
	for index, entry := range entries {
		cycle := index + 1
		name := fmt.Sprintf("%020d.json", cycle)
		if entry.Name() != name {
			return nil, errors.New("history cycle anchor sequence is corrupt")
		}
		intent, err := loadHistoryCycleFile(filepath.Join(directory, name), member.ID, cycle)
		if err != nil {
			return nil, err
		}
		intents = append(intents, intent)
	}
	return intents, nil
}

func persistedHistoryCycle(memberID string, intent HistoryCycleIntent) historyCycle {
	return historyCycle{SchemaVersion: historyCycleSchema, MemberID: memberID, Cycle: intent.Cycle, BeforeFingerprint: intent.BeforeFingerprint, RunPath: intent.RunPath, RecordedAt: intent.RecordedAt, ReportFormat: intent.ReportFormat}
}

func validateHistoryCycleIntent(intent HistoryCycleIntent) error {
	if intent.Cycle < 1 || !isHexDigest(intent.BeforeFingerprint) {
		return errors.New("history cycle pending intent is invalid")
	}
	if _, err := time.Parse(time.RFC3339Nano, intent.RecordedAt); err != nil {
		return errors.New("history cycle pending intent is invalid")
	}
	if intent.ReportFormat != "" && intent.ReportFormat != "fieldfleet.report.v2" {
		return errors.New("history cycle pending intent is invalid")
	}
	cleanRunPath := filepath.ToSlash(filepath.Clean(filepath.FromSlash(intent.RunPath)))
	if intent.RunPath == "" || filepath.IsAbs(intent.RunPath) || cleanRunPath != intent.RunPath || intent.RunPath == ".." || strings.HasPrefix(intent.RunPath, "../") {
		return errors.New("history cycle pending intent is invalid")
	}
	return nil
}

func loadHistoryCycleFile(path, memberID string, cycle int) (HistoryCycleIntent, error) {
	file, err := openIdentityNoFollow(path)
	if err != nil {
		return HistoryCycleIntent{}, errors.New("history cycle anchor is unsafe")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0400 || info.Size() < 1 || info.Size() > maxIdentityBytes {
		return HistoryCycleIntent{}, errors.New("history cycle anchor is unsafe")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxIdentityBytes+1))
	if err != nil || len(raw) > maxIdentityBytes {
		return HistoryCycleIntent{}, errors.New("history cycle anchor is unreadable")
	}
	var got historyCycle
	if json.Unmarshal(raw, &got) != nil || got.SchemaVersion != historyCycleSchema || got.MemberID != memberID || got.Cycle != cycle {
		return HistoryCycleIntent{}, errors.New("history cycle anchor is corrupt")
	}
	canonical, _ := json.Marshal(got)
	canonical = append(canonical, '\n')
	intent := HistoryCycleIntent{Cycle: got.Cycle, BeforeFingerprint: got.BeforeFingerprint, RunPath: got.RunPath, RecordedAt: got.RecordedAt, ReportFormat: got.ReportFormat}
	if !bytes.Equal(raw, canonical) || validateHistoryCycleIntent(intent) != nil {
		return HistoryCycleIntent{}, errors.New("history cycle anchor is corrupt")
	}
	return intent, nil
}

func AcquireMemberLock(stateDir string) (*Lock, error) {
	metaDir := filepath.Join(stateDir, ".field-fleet")
	info, err := os.Lstat(metaDir)
	if err != nil {
		return nil, errors.New("member metadata directory is missing")
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0700 {
		return nil, errors.New("member metadata directory is unsafe")
	}
	return AcquireLock(filepath.Join(metaDir, "run.lock"))
}

func requireRegularOrMissing(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("unsafe non-regular file %q", path)
	}
	return nil
}

func requirePrivateRegularOrMissing(path string, mode os.FileMode) error {
	if err := requireRegularOrMissing(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().Perm() != mode {
		return fmt.Errorf("unsafe permissions on %q: got %04o, want %04o", path, info.Mode().Perm(), mode)
	}
	if info.Size() > maxIdentityBytes {
		return fmt.Errorf("identity file %q is oversized", path)
	}
	return nil
}

func requirePrivateDirectory(path string, mode os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != mode {
		return fmt.Errorf("unsafe private directory %q", path)
	}
	return nil
}

func validCanary(canary Canary) bool {
	if canary.SchemaVersion != canarySchema || canary.MemberID == "" || canary.Track == "" || len(canary.Nonce) != 32 || !isHexDigest(canary.BaselineFingerprint) {
		return false
	}
	if _, err := hex.DecodeString(canary.Nonce); err != nil {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, canary.CreatedAt)
	return err == nil
}

func isHexDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && strings.ToLower(value) == value
}
