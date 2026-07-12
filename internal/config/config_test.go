package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRejectsUnavailablePlaceholder(t *testing.T) {
	command := Command{Argv: []string{filepath.Join(t.TempDir(), "adapter"), "{engine}"}, TimeoutSeconds: 1, Contract: "kova.report.v1"}
	c := Config{SchemaVersion: SchemaVersion, ArtifactRoot: filepath.Join(t.TempDir(), "artifacts"), Members: []Member{{ID: "stable", Track: "stable", StateDir: filepath.Join(t.TempDir(), "state"), Upgrade: command, Smoke: command, Soak: command}}}
	if err := c.Validate(); err == nil {
		t.Fatal("expected base command provider-placeholder rejection")
	}
}

func TestLoadDoesNotResolveMissingRootsToConfigDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fleet.json")
	raw := []byte(`{"schemaVersion":"fieldfleet.config.v1","members":[{"id":"stable","track":"stable","stateDir":"","upgrade":{"argv":["/bin/true"],"timeoutSeconds":1,"contract":"kova.run.receipt.v1"},"smoke":{"argv":["/bin/true"],"timeoutSeconds":1,"contract":"kova.report.v1"},"channels":[],"providers":[],"soak":{"argv":["/bin/true"],"timeoutSeconds":1,"contract":"kova.report.v1"}}]}`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "artifactRoot is required") || !strings.Contains(err.Error(), "stateDir is required") {
		t.Fatalf("missing roots resolved instead of rejected: %v", err)
	}
}

func TestLoadRejectsDuplicateKeysAtEveryDepth(t *testing.T) {
	for _, raw := range []string{
		`{"schemaVersion":"fieldfleet.config.v1","artifactRoot":"a","artifactRoot":"b","members":[]}`,
		`{"schemaVersion":"fieldfleet.config.v1","artifactRoot":"a","members":[{"id":"stable","track":"stable","stateDir":"state","upgrade":{"argv":["/bin/true"],"argv":["/bin/false"],"timeoutSeconds":1,"contract":"kova.run.receipt.v1"},"smoke":{"argv":["/bin/true"],"timeoutSeconds":1,"contract":"kova.report.v1"},"channels":[],"providers":[],"soak":{"argv":["/bin/true"],"timeoutSeconds":1,"contract":"kova.report.v1"}}]}`,
	} {
		path := filepath.Join(t.TempDir(), "fleet.json")
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "duplicate key") {
			t.Fatalf("duplicate config key accepted: %v", err)
		}
	}
}

func TestBoundsLaneEvidenceBeforeExecution(t *testing.T) {
	root := t.TempDir()
	report := Command{Argv: []string{filepath.Join(root, "adapter")}, TimeoutSeconds: 1, Contract: "kova.report.v1"}
	receipt := report
	receipt.Contract = "kova.run.receipt.v1"
	member := Member{ID: "stable", Track: "stable", StateDir: filepath.Join(root, "state"), Upgrade: receipt, Smoke: report, Soak: report}
	member.Channels = make([]ChannelLane, MaxChannelLanesPerMember+1)
	c := Config{SchemaVersion: SchemaVersion, ArtifactRoot: filepath.Join(root, "artifacts"), Members: []Member{member}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "supports at most 8 lanes") {
		t.Fatalf("unbounded channel matrix accepted: %v", err)
	}
	member.Channels = nil
	member.Providers = make([]ProviderLane, MaxProviderLanesPerMember+1)
	c.Members[0] = member
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "supports at most 8 lanes") {
		t.Fatalf("unbounded provider matrix accepted: %v", err)
	}
}

func TestAcceptsHostedProviderLane(t *testing.T) {
	root := t.TempDir()
	report := Command{Argv: []string{filepath.Join(root, "adapter")}, TimeoutSeconds: 1, Contract: "kova.report.v1"}
	upgrade := report
	upgrade.Contract = "kova.run.receipt.v1"
	providerCommand := Command{Argv: []string{filepath.Join(root, "adapter"), "{engine}", "{model}", "{quantization}", "{toolCalling}"}, TimeoutSeconds: 1, Contract: "fieldfleet.provider.receipt.v1"}
	member := Member{
		ID: "stable", Track: "stable", StateDir: filepath.Join(root, "state"),
		Upgrade: upgrade, Smoke: report, Soak: report,
		Providers: []ProviderLane{{ID: "minimax-m3", Engine: "hosted", Model: "MiniMax-M3", Quantization: "provider-managed", ToolCalling: "native", Command: providerCommand}},
	}
	c := Config{SchemaVersion: SchemaVersion, ArtifactRoot: filepath.Join(root, "artifacts"), Members: []Member{member}}
	if err := c.Validate(); err != nil {
		t.Fatalf("hosted provider rejected: %v", err)
	}
}

func TestRequiresPhaseSpecificContracts(t *testing.T) {
	command := Command{Argv: []string{filepath.Join(t.TempDir(), "adapter")}, TimeoutSeconds: 1, Contract: "kova.report.v1"}
	c := Config{SchemaVersion: SchemaVersion, ArtifactRoot: filepath.Join(t.TempDir(), "artifacts"), Members: []Member{{ID: "stable", Track: "stable", StateDir: filepath.Join(t.TempDir(), "state"), Upgrade: command, Smoke: command, Soak: command}}}
	if err := c.Validate(); err == nil {
		t.Fatal("expected upgrade receipt contract rejection")
	}
}

func TestRejectsMalformedPlaceholderBraces(t *testing.T) {
	for _, malformed := range []string{"{state_dir}", "{{stateDir}}", "{stateDir", "stateDir}"} {
		command := Command{Argv: []string{filepath.Join(t.TempDir(), "adapter"), malformed}, TimeoutSeconds: 1, Contract: "kova.report.v1"}
		c := Config{SchemaVersion: SchemaVersion, ArtifactRoot: filepath.Join(t.TempDir(), "artifacts"), Members: []Member{{ID: "stable", Track: "stable", StateDir: filepath.Join(t.TempDir(), "state"), Upgrade: command, Smoke: command, Soak: command}}}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "malformed") {
			t.Fatalf("malformed placeholder %q accepted: %v", malformed, err)
		}
	}
}

func TestValidatesAbsoluteExecutableTemplate(t *testing.T) {
	root := t.TempDir()
	report := Command{Argv: []string{"{stateDir}/bin/adapter"}, TimeoutSeconds: 1, Contract: "kova.report.v1"}
	receipt := report
	receipt.Contract = "kova.run.receipt.v1"
	c := Config{SchemaVersion: SchemaVersion, ArtifactRoot: filepath.Join(root, "artifacts"), Members: []Member{{ID: "stable", Track: "stable", StateDir: filepath.Join(root, "state"), Upgrade: receipt, Smoke: report, Soak: report}}}
	if err := c.Validate(); err != nil {
		t.Fatalf("absolute executable template rejected: %v", err)
	}
}

func TestLoadResolvesRelativeExecutableTemplate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fleet.json")
	raw := []byte(`{"schemaVersion":"fieldfleet.config.v1","artifactRoot":"artifacts","members":[{"id":"stable","track":"stable","stateDir":"state","upgrade":{"argv":["./adapters/{track}"],"timeoutSeconds":1,"contract":"kova.run.receipt.v1"},"smoke":{"argv":["./adapters/{track}"],"timeoutSeconds":1,"contract":"kova.report.v1"},"channels":[],"providers":[],"soak":{"argv":["./adapters/{track}"],"timeoutSeconds":1,"contract":"kova.report.v1"}}]}`)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("relative executable template rejected: %v", err)
	}
	want := filepath.Join(dir, "adapters", "{track}")
	if got := c.Members[0].Upgrade.Argv[0]; got != want {
		t.Fatalf("resolved executable = %q, want %q", got, want)
	}
}
