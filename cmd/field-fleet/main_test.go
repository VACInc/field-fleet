package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestOwnedFixtureCLICompletesTwoStandingCyclesWithoutPathLeaks(t *testing.T) {
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	driver := filepath.Join(root, "fixture-driver")
	build := exec.Command("go", "build", "-o", driver, "./cmd/fixture-driver")
	build.Dir = repo
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fixture driver: %v\n%s", err, output)
	}
	fieldFleet := filepath.Join(root, "field-fleet")
	build = exec.Command("go", "build", "-o", fieldFleet, "./cmd/field-fleet")
	build.Dir = repo
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build field-fleet: %v\n%s", err, output)
	}
	raw, err := os.ReadFile(filepath.Join(repo, "fixtures", "e2e.config.json"))
	if err != nil {
		t.Fatal(err)
	}
	configRaw := strings.ReplaceAll(string(raw), "__ROOT__", filepath.ToSlash(root))
	configRaw = strings.ReplaceAll(configRaw, "__DRIVER__", filepath.ToSlash(driver))
	configPath := filepath.Join(root, "config.json")
	if err := os.WriteFile(configPath, []byte(configRaw), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FIELD_FLEET_TEST_SECRET", "must-not-leak")

	invoke := func(args ...string) []byte {
		t.Helper()
		command := exec.Command(fieldFleet, args...)
		var stdout, stderr bytes.Buffer
		command.Stdout = &stdout
		command.Stderr = &stderr
		if err := command.Run(); err != nil {
			t.Fatalf("run shipped CLI %v: %v stderr=%s stdout=%s", args, err, stderr.String(), stdout.String())
		}
		return stdout.Bytes()
	}

	invoke("validate", "--config", configPath)
	for _, output := range [][]byte{
		invoke("plan", "--config", configPath),
		invoke("enroll", "--config", configPath, "--member", "stable-canary"),
	} {
		if bytes.Contains(output, []byte(root)) || bytes.Contains(output, []byte(driver)) {
			t.Fatalf("dry-run output leaked private paths: %s", output)
		}
	}
	invoke("enroll", "--config", configPath, "--member", "stable-canary", "--execute")
	for cycle := 1; cycle <= 2; cycle++ {
		output := invoke("run", "--config", configPath, "--member", "stable-canary", "--execute")
		if bytes.Contains(output, []byte(root)) || bytes.Contains(output, []byte(driver)) || bytes.Contains(output, []byte("must-not-leak")) {
			t.Fatalf("run receipt leaked private data: %s", output)
		}
		var receipt struct {
			ReportPath string `json:"reportPath"`
		}
		if err := json.Unmarshal(output, &receipt); err != nil || receipt.ReportPath == "" || filepath.IsAbs(receipt.ReportPath) {
			t.Fatalf("invalid redacted receipt: %s err=%v", output, err)
		}
		if _, err := os.Stat(filepath.Join(root, "artifacts", filepath.FromSlash(receipt.ReportPath))); err != nil {
			t.Fatalf("cycle %d report: %v", cycle, err)
		}
	}
}

func TestCLIErrorRedactsAbsolutePaths(t *testing.T) {
	got := redactCLIError(&os.PathError{Op: "open", Path: "/private/customer name/config.json,secondary", Err: os.ErrPermission})
	if strings.Contains(got, "/private/") || strings.Contains(got, "customer") || got != "operation failed; private details withheld" {
		t.Fatalf("unredacted error: %s", got)
	}
}

func TestFlagParseDoesNotEchoPrivateValues(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := run([]string{"run", "--execute=/private/customer name/config.json"}, &stdout, &stderr)
	if err == nil || strings.Contains(stderr.String(), "/private/") || strings.Contains(stderr.String(), "customer") {
		t.Fatalf("flag parse leaked private value: err=%v stderr=%q", err, stderr.String())
	}
}

func TestExecuteFalseOperandCannotMutate(t *testing.T) {
	for _, command := range []string{"enroll", "run"} {
		var stdout, stderr bytes.Buffer
		err := run([]string{command, "--execute", "false"}, &stdout, &stderr)
		if err == nil || !strings.Contains(err.Error(), "unexpected positional") {
			t.Fatalf("%s accepted ambiguous false operand: %v", command, err)
		}
	}
}

type failingWriter struct {
	err error
}

func (w failingWriter) Write([]byte) (int, error) {
	return 0, w.err
}

func TestRunReceiptEncodingFailureIsReturned(t *testing.T) {
	want := errors.New("receipt sink failed")
	runFailure := errors.New("run failed")
	got := completeRun(failingWriter{err: want}, map[string]any{"schemaVersion": "fieldfleet.run.receipt.v1"}, runFailure)
	if !errors.Is(got, want) || !errors.Is(got, runFailure) {
		t.Fatalf("receipt error was discarded: %v", got)
	}
}
