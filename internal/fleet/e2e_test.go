package fleet

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/VACInc/field-fleet/internal/config"
	"github.com/VACInc/field-fleet/internal/contracts"
	"github.com/VACInc/field-fleet/internal/safety"
)

func TestTwoCycleStateAccumulationAndAdapters(t *testing.T) {
	root := t.TempDir()
	repo := repoRoot(t)
	driver := filepath.Join(root, "fixture-driver")
	build := exec.Command("go", "build", "-o", driver, "./cmd/fixture-driver")
	build.Dir = repo
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build fixture driver: %v\n%s", err, output)
	}
	templateRaw, err := os.ReadFile(filepath.Join(repo, "fixtures", "e2e.config.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw := strings.ReplaceAll(string(templateRaw), "__ROOT__", filepath.ToSlash(root))
	raw = strings.ReplaceAll(raw, "__DRIVER__", filepath.ToSlash(driver))
	configPath := filepath.Join(root, "e2e.json")
	if err := os.WriteFile(configPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := safety.ValidatePaths(c); err != nil {
		t.Fatal(err)
	}
	member, _ := c.Member("stable-canary")
	if _, err := safety.Enroll(*member, time.Unix(100, 0)); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FIELD_FLEET_TEST_SECRET", "must-not-leak")

	first, firstPath, err := Run(c, member.ID, true, time.Unix(200, 0))
	if err != nil {
		t.Fatalf("first run: %v phases=%+v report=%s", err, first.FieldFleet.Phases, firstPath)
	}
	second, secondPath, err := Run(c, member.ID, true, time.Unix(300, 0))
	if err != nil {
		t.Fatal(err)
	}
	if first.FieldFleet.Cycle != 1 || second.FieldFleet.Cycle != 2 {
		t.Fatalf("cycles: %d %d", first.FieldFleet.Cycle, second.FieldFleet.Cycle)
	}
	if second.FieldFleet.Continuity.PreviousFingerprint != second.FieldFleet.Continuity.BeforeFingerprint || !second.FieldFleet.Continuity.MatchesPreviousAfter {
		t.Fatal("second cycle did not prove state continuity")
	}
	if first.FieldFleet.Continuity.AfterFingerprint == second.FieldFleet.Continuity.AfterFingerprint {
		t.Fatal("state did not accumulate")
	}
	member.Upgrade.Argv = append(member.Upgrade.Argv, "--fail")
	third, _, err := Run(c, member.ID, true, time.Unix(400, 0))
	if err == nil {
		t.Fatal("expected owned upgrade failure")
	}
	if third == nil || third.FieldFleet.Phases[0].Status != "FAIL" {
		t.Fatalf("failed upgrade evidence: %+v", third)
	}
	for _, phase := range third.FieldFleet.Phases[1:] {
		if phase.Status != "BLOCKED" || phase.FailureKind != "prerequisite-failed" {
			t.Fatalf("later phase executed after failure: %+v", phase)
		}
	}
	wantPhases := []string{"upgrade", "smoke", "channel", "channel", "provider", "provider", "provider", "soak"}
	for i, want := range wantPhases {
		if second.FieldFleet.Phases[i].Phase != want {
			t.Fatalf("phase[%d]=%s want %s", i, second.FieldFleet.Phases[i].Phase, want)
		}
	}
	if len(second.FieldFleet.Channels) != 2 || second.FieldFleet.Channels[0].Mode != "mock" || second.FieldFleet.Channels[1].Mode != "live" {
		t.Fatalf("channel receipts: %+v", second.FieldFleet.Channels)
	}
	if len(second.FieldFleet.Providers) != 3 || second.FieldFleet.Providers[0].Engine != "ollama" || second.FieldFleet.Providers[1].Engine != "vllm" || second.FieldFleet.Providers[2].Engine != "llama.cpp" {
		t.Fatalf("provider receipts: %+v", second.FieldFleet.Providers)
	}
	for _, reportPath := range []string{firstPath, secondPath} {
		reportRaw, err := os.ReadFile(reportPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := contracts.Validate("kova.report.v1", reportRaw); err != nil {
			t.Fatalf("invalid Kova report: %v", err)
		}
		var aligned Report
		if err := json.Unmarshal(reportRaw, &aligned); err != nil {
			t.Fatal(err)
		}
		if aligned.Controls.Repeat != 1 || aligned.Controls.Auth != "skip" || aligned.Auth.RequestedMode != "skip" || aligned.NetworkFrontage.SchemaVersion != "kova.networkFrontage.v1" {
			t.Fatalf("Kova control envelope is incomplete: %+v", aligned)
		}
		if aligned.Platform.Release == "" || aligned.FieldFleet.KovaReportSchema != "kova.report.v1" || aligned.FieldFleet.KovaReviewedCommit != KovaReviewedCommit {
			t.Fatalf("Kova compatibility identity is incomplete: platform=%+v extension=%+v", aligned.Platform, aligned.FieldFleet)
		}
		if runtime.GOARCH == "amd64" && aligned.Platform.Arch != "x64" {
			t.Fatalf("Kova platform architecture was not normalized: %+v", aligned.Platform)
		}
		if aligned.OutputPaths["markdown"] == "" || aligned.OutputPaths["summary"] == "" || aligned.Summary.Proof.RecordCount != len(aligned.Records) || aligned.Summary.Proof.RequiredTotal != len(aligned.Records) {
			t.Fatalf("Kova outputs or proof summary are incomplete: paths=%+v proof=%+v", aligned.OutputPaths, aligned.Summary.Proof)
		}
		for _, record := range aligned.Records {
			if record.Repeat.Index != 1 || record.Repeat.Total != 1 || record.Cleanup != "retained" || record.RetainedReason != "field-fleet-standing-member" || record.Measurements.ResourceMeasurementScope != "harness" {
				t.Fatalf("record is not aligned with standing-lane semantics: %+v", record)
			}
		}
		if strings.Contains(string(reportRaw), driver) || strings.Contains(string(reportRaw), "must-not-leak") || strings.Contains(string(reportRaw), "--phase") {
			t.Fatal("public report leaked argv, environment, or private output")
		}
		for _, suffix := range []string{".html", ".md", ".summary.json"} {
			if _, err := os.Stat(strings.TrimSuffix(reportPath, ".json") + suffix); err != nil {
				t.Fatal(err)
			}
		}
		compactRaw, err := os.ReadFile(strings.TrimSuffix(reportPath, ".json") + ".summary.json")
		if err != nil {
			t.Fatal(err)
		}
		var compact map[string]any
		if err := json.Unmarshal(compactRaw, &compact); err != nil {
			t.Fatal(err)
		}
		decision, decisionOK := compact["decision"].(map[string]any)
		_, coverageOK := compact["coverage"].(map[string]any)
		if compact["schemaVersion"] != "kova.report.summary.v1" || !decisionOK || decision["verdict"] != "PASS" || !coverageOK || compact["findings"] == nil || compact["groups"] == nil || compact["samples"] == nil || compact["artifacts"] == nil {
			t.Fatalf("compact Kova summary is incomplete: %+v", compact)
		}
		groups, groupsOK := compact["groups"].([]any)
		samples, samplesOK := compact["samples"].([]any)
		if !samplesOK || len(samples) == 0 {
			t.Fatalf("compact Kova samples are missing: %+v", compact["samples"])
		}
		firstSample, sampleObjectOK := samples[0].(map[string]any)
		measurements, measurementsOK := firstSample["measurements"].(map[string]any)
		resources, resourcesOK := measurements["resources"].(map[string]any)
		if !groupsOK || len(groups) != len(aligned.Records) || len(samples) != len(aligned.Records) || !sampleObjectOK || firstSample["repeatTotal"] != float64(1) || !measurementsOK || !resourcesOK || resources["resourceMeasurementScope"] != "harness" {
			t.Fatalf("compact Kova groups or repeat metadata are inconsistent: groups=%+v samples=%+v", groups, samples)
		}
		indexRaw, err := os.ReadFile(filepath.Join(filepath.Dir(reportPath), "artifact-index.json"))
		if err != nil {
			t.Fatal(err)
		}
		var index kovaArtifactIndex
		if err := json.Unmarshal(indexRaw, &index); err != nil || index.SchemaVersion != "kova.artifact.index.v1" || index.FileCount != len(index.Entries) || index.FileCount == 0 {
			t.Fatalf("invalid Kova artifact index: index=%+v err=%v", index, err)
		}
	}
	state, err := os.Open(filepath.Join(member.StateDir, "accumulated-cycles.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	scanner := bufio.NewScanner(state)
	lines := 0
	for scanner.Scan() {
		lines++
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if lines != 3 {
		t.Fatalf("accumulated state lines=%d want 3", lines)
	}
}

func TestMissingRequiredContractIsIncompleteAndBlocksDependents(t *testing.T) {
	root := t.TempDir()
	member := minimalValidMember(root)
	c := &config.Config{SchemaVersion: config.SchemaVersion, ArtifactRoot: filepath.Join(root, "artifacts"), Members: []config.Member{member}}
	if _, err := safety.Enroll(member, time.Unix(10, 0)); err != nil {
		t.Fatal(err)
	}
	report, _, err := Run(c, member.ID, true, time.Unix(20, 0))
	if err == nil || report == nil {
		t.Fatalf("missing required receipt did not fail closed: report=%+v err=%v", report, err)
	}
	if report.FieldFleet.Phases[0].Status != "INCOMPLETE" || report.FieldFleet.Phases[0].FailureKind != "contract" {
		t.Fatalf("missing proof was not classified INCOMPLETE: %+v", report.FieldFleet.Phases[0])
	}
	for _, phase := range report.FieldFleet.Phases[1:] {
		if phase.Status != "BLOCKED" {
			t.Fatalf("dependent phase was not blocked: %+v", phase)
		}
	}
	if report.Summary.Proof.RequiredMissing != len(report.Records) || report.Summary.Statuses["FAIL"] != 0 {
		t.Fatalf("proof summary contradicts missing evidence: %+v", report.Summary)
	}
}

func TestValidatedNonPassingContractKeepsProofComplete(t *testing.T) {
	member := config.Member{ID: "stable-canary", Track: "stable"}
	task := task{phase: "smoke", command: config.Command{Contract: "kova.report.v1"}}
	phase := PhaseEvidence{Phase: task.phase, Status: "FAIL", FailureKind: "contract-reported-fail", ContractSHA256: strings.Repeat("a", 64)}
	record := recordFor(member, task, phase)
	if record.Status != "FAIL" || record.EvidenceLedger.Completeness != "complete" || record.EvidenceLedger.Summary.RequiredFailed != 0 || record.EvidenceLedger.Entries[0].Status != "passed" {
		t.Fatalf("validated contract proof was conflated with adapter outcome: %+v", record)
	}
	report := &Report{Summary: Summary{Statuses: map[string]int{"FAIL": 1}, Proof: emptyProofSummary()}, Records: []Record{record}, FieldFleet: Evidence{Phases: []PhaseEvidence{phase}}}
	findings := compactFindings(report)
	decision := compactDecision(report, len(findings))
	if len(findings) != 1 || decision["blockingFindingCount"] != 1 || compactFailureBrief(report, decision) == nil {
		t.Fatalf("validated non-passing contract disappeared from compact evidence: findings=%+v decision=%+v", findings, decision)
	}
}

func TestCompactDecisionDoesNotPassMixedSkippedOrDryRun(t *testing.T) {
	for _, status := range []string{"SKIPPED", "DRY-RUN"} {
		report := &Report{Summary: Summary{Statuses: map[string]int{"PASS": 1, status: 1}}}
		decision := compactDecision(report, 0)
		if decision["verdict"] != status || decision["ok"] != false {
			t.Fatalf("mixed %s cycle was declared successful: %+v", status, decision)
		}
	}
}

func TestContractBindingFailureKeepsReceiptAndFailsInvariant(t *testing.T) {
	member := config.Member{ID: "stable-canary", Track: "stable"}
	task := task{phase: "smoke", command: config.Command{Contract: "kova.report.v1"}}
	phase := PhaseEvidence{Phase: task.phase, Status: "FAIL", FailureKind: "contract-binding", ContractSHA256: strings.Repeat("a", 64)}
	record := recordFor(member, task, phase)
	if record.EvidenceLedger.Completeness != "complete" || record.EvidenceLedger.Summary.Required != 2 || record.EvidenceLedger.Summary.RequiredFailed != 1 || len(record.EvidenceLedger.Entries) != 2 || record.EvidenceLedger.Entries[0].Status != "passed" || record.EvidenceLedger.Entries[1].Category != "invariant" || record.EvidenceLedger.Entries[1].Status != "failed" {
		t.Fatalf("contract-binding proof is contradictory: %+v", record.EvidenceLedger)
	}
}

func TestFirstCycleRejectsStateChangedAfterEnrollment(t *testing.T) {
	root := t.TempDir()
	member := minimalValidMember(root)
	c := &config.Config{SchemaVersion: config.SchemaVersion, ArtifactRoot: filepath.Join(root, "artifacts"), Members: []config.Member{member}}
	if _, err := safety.Enroll(member, time.Unix(10, 0)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(member.StateDir, "untracked-change"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Run(c, member.ID, true, time.Unix(20, 0)); err == nil || !strings.Contains(err.Error(), "continuity failure") {
		t.Fatalf("expected first-cycle continuity rejection, got %v", err)
	}
}

func TestMissingHistoryCannotRestartCompletedMemberAtCycleOne(t *testing.T) {
	root := t.TempDir()
	member := minimalValidMember(root)
	c := &config.Config{SchemaVersion: config.SchemaVersion, ArtifactRoot: filepath.Join(root, "fresh-artifacts"), Members: []config.Member{member}}
	if _, err := safety.Enroll(member, time.Unix(10, 0)); err != nil {
		t.Fatal(err)
	}
	before, err := safety.StateFingerprint(member.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	pending := historyEntry{SchemaVersion: "fieldfleet.history.v2", Event: "pending", Cycle: 1, BeforeFingerprint: before, RunPath: filepath.ToSlash(filepath.Join("runs", member.ID, "cycle-000001")), RecordedAt: time.Unix(20, 0).UTC().Format(time.RFC3339Nano), ReportFormat: reportFormatV2}
	if err := safety.EnsureHistoryCycle(member, historyCycleIntent(pending)); err != nil {
		t.Fatal(err)
	}
	report, _, err := Run(c, member.ID, true, time.Unix(30, 0))
	if err == nil || report == nil || report.FieldFleet.Cycle != 1 || len(report.FieldFleet.Phases) == 0 || report.FieldFleet.Phases[0].FailureKind != "interrupted" {
		t.Fatalf("missing history silently restarted the member: report=%+v err=%v", report, err)
	}
}

func TestPendingCycleRecoversToFinalFailureEvidence(t *testing.T) {
	root := t.TempDir()
	member := minimalValidMember(root)
	c := &config.Config{SchemaVersion: config.SchemaVersion, ArtifactRoot: filepath.Join(root, "artifacts"), Members: []config.Member{member}}
	if _, err := safety.Enroll(member, time.Unix(10, 0)); err != nil {
		t.Fatal(err)
	}
	before, err := safety.StateFingerprint(member.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	runRel := filepath.Join("runs", member.ID, "cycle-000001")
	historyPath := filepath.Join(c.ArtifactRoot, "history", member.ID)
	pending := historyEntry{SchemaVersion: "fieldfleet.history.v2", Event: "pending", Cycle: 1, BeforeFingerprint: before, RunPath: filepath.ToSlash(runRel), RecordedAt: time.Unix(20, 0).UTC().Format(time.RFC3339Nano)}
	if _, err := appendHistory(historyPath, pending, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(historyPath, ".field-fleet-pending-interrupted"), []byte("partial history event"), 0600); err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(c.ArtifactRoot, runRel)
	if err := os.MkdirAll(runDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, ".field-fleet-pending-interrupted"), []byte("partial report"), 0600); err != nil {
		t.Fatal(err)
	}
	unsafeArtifact := filepath.Join(runDir, "adapter-left-public.txt")
	if err := os.WriteFile(unsafeArtifact, []byte("invalid retained artifact"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unsafeArtifact, 0644); err != nil {
		t.Fatal(err)
	}
	unreadableArtifact := filepath.Join(runDir, "adapter-left-unreadable.txt")
	if err := os.WriteFile(unreadableArtifact, []byte("invalid unreadable artifact"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unreadableArtifact, 0000); err != nil {
		t.Fatal(err)
	}
	unreadableDir := filepath.Join(runDir, "adapter-left-unreadable-dir")
	if err := os.Mkdir(unreadableDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unreadableDir, "nested"), []byte("hidden"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unreadableDir, 0000); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chmod(unreadableDir, 0700); err != nil {
			t.Errorf("restore test directory permissions: %v", err)
		}
	}()
	report, reportPath, err := Run(c, member.ID, true, time.Unix(30, 0))
	if err == nil || !strings.Contains(err.Error(), "recovered an interrupted") {
		t.Fatalf("recovery err=%v", err)
	}
	if report == nil || report.FieldFleet.Cycle != 1 || report.FieldFleet.Phases[0].FailureKind != "interrupted" {
		t.Fatalf("recovery report=%+v", report)
	}
	foundArtifactFailure := false
	for _, phase := range report.FieldFleet.Phases {
		foundArtifactFailure = foundArtifactFailure || phase.FailureKind == "artifact-policy"
	}
	if !foundArtifactFailure {
		t.Fatalf("manifest violation did not become failure evidence: %+v", report.FieldFleet.Phases)
	}
	if _, err := os.Stat(reportPath); err != nil {
		t.Fatal(err)
	}
	history, err := readHistory(historyPath, c.ArtifactRoot, member.ID)
	if err != nil {
		t.Fatal(err)
	}
	if history.Pending != nil || history.LastFinal.Cycle != 1 {
		t.Fatalf("history was not finalized: %+v", history)
	}
	htmlPath := strings.TrimSuffix(reportPath, ".json") + ".html"
	html, err := os.OpenFile(htmlPath, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := html.WriteString("tamper"); err != nil {
		html.Close()
		t.Fatal(err)
	}
	if err := html.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := readHistory(historyPath, c.ArtifactRoot, member.ID); err == nil || !strings.Contains(err.Error(), "report.html\" digest mismatch") {
		t.Fatalf("expected finalized artifact tamper detection, got %v", err)
	}
}

func TestPendingCycleWithCompleteValidatedReportFinalizesAsSuccess(t *testing.T) {
	root := t.TempDir()
	member := minimalValidMember(root)
	c := &config.Config{SchemaVersion: config.SchemaVersion, ArtifactRoot: filepath.Join(root, "artifacts"), Members: []config.Member{member}}
	if _, err := safety.Enroll(member, time.Unix(10, 0)); err != nil {
		t.Fatal(err)
	}
	before, err := safety.StateFingerprint(member.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	runRel := filepath.Join("runs", member.ID, "cycle-000001")
	historyPath := filepath.Join(c.ArtifactRoot, "history", member.ID)
	pending := historyEntry{SchemaVersion: "fieldfleet.history.v2", Event: "pending", Cycle: 1, BeforeFingerprint: before, RunPath: filepath.ToSlash(runRel), RecordedAt: time.Unix(20, 0).UTC().Format(time.RFC3339Nano)}
	if _, err := appendHistory(historyPath, pending, ""); err != nil {
		t.Fatal(err)
	}
	if err := safety.EnsureHistoryCycle(member, historyCycleIntent(pending)); err != nil {
		t.Fatal(err)
	}
	after, err := safety.StateFingerprint(member.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(c.ArtifactRoot, runRel)
	if err := os.MkdirAll(runDir, 0700); err != nil {
		t.Fatal(err)
	}
	report := newReport(member, 1, time.Unix(20, 0), filepath.ToSlash(runRel), before, before, true)
	report.FieldFleet.Continuity.AfterFingerprint = after
	completed := task{phase: "smoke", command: config.Command{Contract: "kova.report.v1"}}
	phase := PhaseEvidence{Phase: completed.phase, Status: "PASS", Contract: completed.command.Contract, ExitCode: 0}
	report.FieldFleet.Phases = append(report.FieldFleet.Phases, phase)
	report.Records = append(report.Records, recordFor(member, completed, phase))
	recalculateReportSummary(report)
	if _, _, _, err := writeReportArtifacts(report, runDir); err != nil {
		t.Fatal(err)
	}
	recovered, _, err := Run(c, member.ID, true, time.Unix(30, 0))
	if err != nil {
		t.Fatalf("complete report recovery failed: %v", err)
	}
	if recovered == nil || recovered.Summary.Statuses["PASS"] != 1 || recovered.Summary.Statuses["FAIL"] != 0 {
		t.Fatalf("complete report recovery produced contradictory evidence: %+v", recovered)
	}
	history, err := readHistory(historyPath, c.ArtifactRoot, member.ID)
	if err != nil {
		t.Fatal(err)
	}
	if history.Pending != nil || history.LastFinal.Cycle != 1 || history.LastFinal.ReportFormat != reportFormatV2 || len(history.LastFinal.CompanionSHA256) != 4 {
		t.Fatalf("complete report recovery did not finalize history: %+v", history)
	}
}

func TestPendingLegacyReportRecoversAndFinalizes(t *testing.T) {
	root := t.TempDir()
	member := minimalValidMember(root)
	c := &config.Config{SchemaVersion: config.SchemaVersion, ArtifactRoot: filepath.Join(root, "artifacts"), Members: []config.Member{member}}
	if _, err := safety.Enroll(member, time.Unix(10, 0)); err != nil {
		t.Fatal(err)
	}
	before, err := safety.StateFingerprint(member.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	runRel := filepath.Join("runs", member.ID, "cycle-000001")
	historyPath := filepath.Join(c.ArtifactRoot, "history", member.ID)
	pending := historyEntry{SchemaVersion: "fieldfleet.history.v2", Event: "pending", Cycle: 1, BeforeFingerprint: before, RunPath: filepath.ToSlash(runRel), RecordedAt: time.Unix(20, 0).UTC().Format(time.RFC3339Nano)}
	if _, err := appendHistory(historyPath, pending, ""); err != nil {
		t.Fatal(err)
	}
	if err := safety.EnsureHistoryCycle(member, historyCycleIntent(pending)); err != nil {
		t.Fatal(err)
	}
	after, err := safety.StateFingerprint(member.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(c.ArtifactRoot, runRel)
	if err := os.MkdirAll(runDir, 0700); err != nil {
		t.Fatal(err)
	}
	report := newReport(member, 1, time.Unix(20, 0), filepath.ToSlash(runRel), before, before, true)
	report.FieldFleet.Continuity.AfterFingerprint = after
	completed := task{phase: "smoke", command: config.Command{Contract: "kova.report.v1"}}
	phase := PhaseEvidence{Phase: completed.phase, Status: "PASS", Contract: completed.command.Contract, ExitCode: 0}
	report.FieldFleet.Phases = append(report.FieldFleet.Phases, phase)
	report.Records = append(report.Records, recordFor(member, completed, phase))
	recalculateReportSummary(report)
	reportPath, currentRaw, _, err := writeReportArtifacts(report, runDir)
	if err != nil {
		t.Fatal(err)
	}
	var legacy map[string]any
	if err := json.Unmarshal(currentRaw, &legacy); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"controls", "auth", "platform", "networkFrontage", "performance", "baseline", "gate"} {
		delete(legacy, field)
	}
	extension := legacy["fieldFleet"].(map[string]any)
	delete(extension, "kovaReportSchema")
	delete(extension, "kovaReviewedCommit")
	legacyRaw, err := json.MarshalIndent(legacy, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reportPath, append(legacyRaw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	recovered, _, err := Run(c, member.ID, true, time.Unix(30, 0))
	if err != nil || recovered == nil || recovered.FieldFleet.Cycle != 1 {
		t.Fatalf("legacy pending report was not finalized: report=%+v err=%v", recovered, err)
	}
	history, err := readHistory(historyPath, c.ArtifactRoot, member.ID)
	if err != nil || history.Pending != nil || history.LastFinal.Cycle != 1 {
		t.Fatalf("legacy recovery did not close pending history: history=%+v err=%v", history, err)
	}
}

func TestPendingCycleWithCompleteFailedReportPreservesFailureStatus(t *testing.T) {
	root := t.TempDir()
	member := minimalValidMember(root)
	c := &config.Config{SchemaVersion: config.SchemaVersion, ArtifactRoot: filepath.Join(root, "artifacts"), Members: []config.Member{member}}
	if _, err := safety.Enroll(member, time.Unix(10, 0)); err != nil {
		t.Fatal(err)
	}
	before, err := safety.StateFingerprint(member.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	runRel := filepath.Join("runs", member.ID, "cycle-000001")
	historyPath := filepath.Join(c.ArtifactRoot, "history", member.ID)
	pending := historyEntry{SchemaVersion: "fieldfleet.history.v2", Event: "pending", Cycle: 1, BeforeFingerprint: before, RunPath: filepath.ToSlash(runRel), RecordedAt: time.Unix(20, 0).UTC().Format(time.RFC3339Nano), ReportFormat: reportFormatV2}
	if _, err := appendHistory(historyPath, pending, ""); err != nil {
		t.Fatal(err)
	}
	if err := safety.EnsureHistoryCycle(member, historyCycleIntent(pending)); err != nil {
		t.Fatal(err)
	}
	after, err := safety.StateFingerprint(member.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(c.ArtifactRoot, runRel)
	if err := os.MkdirAll(runDir, 0700); err != nil {
		t.Fatal(err)
	}
	report := newReport(member, 1, time.Unix(20, 0), filepath.ToSlash(runRel), before, before, true)
	report.FieldFleet.Continuity.AfterFingerprint = after
	failed := task{phase: "smoke", command: config.Command{Contract: "kova.report.v1"}}
	phase := PhaseEvidence{Phase: failed.phase, Status: "FAIL", Contract: failed.command.Contract, ExitCode: 1, FailureKind: "exit"}
	report.FieldFleet.Phases = append(report.FieldFleet.Phases, phase)
	report.Records = append(report.Records, recordFor(member, failed, phase))
	recalculateReportSummary(report)
	if _, _, _, err := writeReportArtifacts(report, runDir); err != nil {
		t.Fatal(err)
	}
	recovered, _, err := Run(c, member.ID, true, time.Unix(30, 0))
	if err == nil || !strings.Contains(err.Error(), "one or more fleet phases failed") {
		t.Fatalf("failed recovered report returned success: report=%+v err=%v", recovered, err)
	}
	if recovered == nil || recovered.Summary.Statuses["FAIL"] != 1 {
		t.Fatalf("failed recovery evidence was lost: %+v", recovered)
	}
	history, readErr := readHistory(historyPath, c.ArtifactRoot, member.ID)
	if readErr != nil || history.Pending != nil || history.LastFinal.Cycle != 1 {
		t.Fatalf("failed report recovery did not finalize history: history=%+v err=%v", history, readErr)
	}
}

func TestPendingCycleRefusesNoncanonicalHTML(t *testing.T) {
	root := t.TempDir()
	member := minimalValidMember(root)
	c := &config.Config{SchemaVersion: config.SchemaVersion, ArtifactRoot: filepath.Join(root, "artifacts"), Members: []config.Member{member}}
	if _, err := safety.Enroll(member, time.Unix(10, 0)); err != nil {
		t.Fatal(err)
	}
	before, err := safety.StateFingerprint(member.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	runRel := filepath.Join("runs", member.ID, "cycle-000001")
	historyPath := filepath.Join(c.ArtifactRoot, "history", member.ID)
	pending := historyEntry{SchemaVersion: "fieldfleet.history.v2", Event: "pending", Cycle: 1, BeforeFingerprint: before, RunPath: filepath.ToSlash(runRel), RecordedAt: time.Unix(20, 0).UTC().Format(time.RFC3339Nano), ReportFormat: reportFormatV2}
	if _, err := appendHistory(historyPath, pending, ""); err != nil {
		t.Fatal(err)
	}
	if err := safety.EnsureHistoryCycle(member, historyCycleIntent(pending)); err != nil {
		t.Fatal(err)
	}
	after, err := safety.StateFingerprint(member.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	runDir := filepath.Join(c.ArtifactRoot, runRel)
	if err := os.MkdirAll(runDir, 0700); err != nil {
		t.Fatal(err)
	}
	report := newReport(member, 1, time.Unix(20, 0), filepath.ToSlash(runRel), before, before, true)
	report.FieldFleet.Continuity.AfterFingerprint = after
	completed := task{phase: "smoke", command: config.Command{Contract: "kova.report.v1"}}
	phase := PhaseEvidence{Phase: completed.phase, Status: "PASS", Contract: completed.command.Contract, ExitCode: 0}
	report.FieldFleet.Phases = append(report.FieldFleet.Phases, phase)
	report.Records = append(report.Records, recordFor(member, completed, phase))
	recalculateReportSummary(report)
	if _, _, _, err := writeReportArtifacts(report, runDir); err != nil {
		t.Fatal(err)
	}
	html, err := os.OpenFile(filepath.Join(runDir, "report.html"), os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := html.WriteString("tampered"); err != nil {
		html.Close()
		t.Fatal(err)
	}
	if err := html.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Run(c, member.ID, true, time.Unix(30, 0)); err == nil || !strings.Contains(err.Error(), "HTML does not match") {
		t.Fatalf("noncanonical pending HTML was finalized: %v", err)
	}
	history, err := readHistory(historyPath, c.ArtifactRoot, member.ID)
	if err != nil || history.Pending == nil {
		t.Fatalf("noncanonical HTML did not remain pending: history=%+v err=%v", history, err)
	}
}

func TestFinalizedRunVerifiesEveryCanonicalCompanion(t *testing.T) {
	runDir := t.TempDir()
	member := config.Member{ID: "stable-canary", Track: "stable"}
	fingerprint := strings.Repeat("a", 64)
	report := newReport(member, 1, time.Unix(20, 0), filepath.ToSlash(filepath.Join("runs", member.ID, "cycle-000001")), fingerprint, fingerprint, true)
	report.FieldFleet.Continuity.AfterFingerprint = fingerprint
	task := task{phase: "smoke", command: config.Command{Contract: "kova.report.v1"}}
	phase := PhaseEvidence{Phase: task.phase, Status: "PASS", Contract: task.command.Contract, ExitCode: 0}
	report.FieldFleet.Phases = append(report.FieldFleet.Phases, phase)
	report.Records = append(report.Records, recordFor(member, task, phase))
	recalculateReportSummary(report)
	_, raw, htmlSHA, err := writeReportArtifacts(report, runDir)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	companionSHA, err := reportCompanionDigests(runDir)
	if err != nil {
		t.Fatal(err)
	}
	entry := historyEntry{Cycle: 1, RunPath: filepath.Base(runDir), ReportSHA256: hex.EncodeToString(digest[:]), HTMLSHA256: htmlSHA, BeforeFingerprint: fingerprint, AfterFingerprint: fingerprint, ReportFormat: reportFormatV2, CompanionSHA256: companionSHA}
	if err := verifyFinalizedRun(filepath.Dir(runDir), member.ID, entry); err != nil {
		t.Fatalf("fresh finalized report did not verify: %v", err)
	}
	summary, err := os.OpenFile(filepath.Join(runDir, "report.summary.json"), os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := summary.WriteString("tamper"); err != nil {
		summary.Close()
		t.Fatal(err)
	}
	if err := summary.Close(); err != nil {
		t.Fatal(err)
	}
	if err := verifyFinalizedRun(filepath.Dir(runDir), member.ID, entry); err == nil || !strings.Contains(err.Error(), "report.summary.json\" digest mismatch") {
		t.Fatalf("tampered finalized summary was accepted: %v", err)
	}
}

func TestKovaArtifactIndexUsesManifestBounds(t *testing.T) {
	runDir := t.TempDir()
	oversizedPath := filepath.Join(runDir, "oversized-private-evidence.bin")
	file, err := os.OpenFile(oversizedPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxManifestBytes + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	member := config.Member{ID: "stable-canary", Track: "stable"}
	fingerprint := strings.Repeat("b", 64)
	report := newReport(member, 1, time.Unix(20, 0), "runs/stable-canary/cycle-000001", fingerprint, fingerprint, true)
	report.FieldFleet.Continuity.AfterFingerprint = fingerprint
	task := task{phase: "smoke", command: config.Command{Contract: "kova.report.v1"}}
	phase := PhaseEvidence{Phase: task.phase, Status: "PASS", Contract: task.command.Contract, ExitCode: 0}
	report.Records = append(report.Records, recordFor(member, task, phase))
	recalculateReportSummary(report)
	if _, _, _, err := writeReportArtifacts(report, runDir); err != nil {
		t.Fatal(err)
	}
	indexRaw, err := os.ReadFile(filepath.Join(runDir, "artifact-index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index kovaArtifactIndex
	if err := json.Unmarshal(indexRaw, &index); err != nil {
		t.Fatal(err)
	}
	if index.Complete || index.FileCount > maxManifestFiles+5 || int64(len(indexRaw)) > maxReportBytes {
		t.Fatalf("degraded index escaped its bounds: %+v bytes=%d", index, len(indexRaw))
	}
	if report.Summary.Statuses["INCOMPLETE"] != 1 || report.Summary.Proof.RequiredFailed != 1 {
		t.Fatalf("degraded artifact evidence was misclassified: %+v", report.Summary)
	}
	findings := compactFindings(report)
	if len(findings) != 1 || findings[0]["severity"] != "incomplete" {
		t.Fatalf("failed artifact proof was not classified incomplete: %+v", findings)
	}
	for _, entry := range index.Entries {
		if entry.Path == filepath.Base(oversizedPath) {
			t.Fatal("oversized evidence was hashed into the portable index")
		}
	}
}

func minimalValidMember(root string) config.Member {
	upgrade := config.Command{Argv: []string{"/bin/true"}, TimeoutSeconds: 1, Contract: "kova.run.receipt.v1"}
	report := config.Command{Argv: []string{"/bin/true"}, TimeoutSeconds: 1, Contract: "kova.report.v1"}
	return config.Member{ID: "stable-canary", Track: "stable", StateDir: filepath.Join(root, "state", "stable"), Upgrade: upgrade, Smoke: report, Soak: report}
}

func TestBoundedArtifactHashesEntireStream(t *testing.T) {
	artifact, err := newBoundedArtifact(filepath.Join(t.TempDir(), "stdout.bin"), 4)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := artifact.Write([]byte("abcdefgh")); err != nil {
		t.Fatal(err)
	}
	evidence := artifact.Evidence()
	if err := artifact.Close(); err != nil {
		t.Fatal(err)
	}
	if evidence.Bytes != 8 || evidence.CapturedBytes != 4 || !evidence.Truncated || len(evidence.SHA256) != 64 || len(evidence.StreamSHA256) != 64 || evidence.SHA256 == evidence.StreamSHA256 {
		t.Fatalf("evidence=%+v", evidence)
	}
}

func TestWriteExclusiveDoesNotReplaceConcurrentWinner(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "winner")
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, value := range []string{"first", "second"} {
		value := value
		go func() {
			<-start
			results <- writeExclusive(path, []byte(value), 0600)
		}()
	}
	close(start)
	firstErr, secondErr := <-results, <-results
	if (firstErr == nil) == (secondErr == nil) {
		t.Fatalf("exclusive writers did not produce exactly one winner: %v / %v", firstErr, secondErr)
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != "first" && string(raw) != "second" {
		t.Fatalf("published winner is invalid: %q err=%v", raw, err)
	}
}

func TestHistoryEventsArePublishedReadOnly(t *testing.T) {
	historyPath := filepath.Join(t.TempDir(), "history")
	memberID := "stable-canary"
	entry := historyEntry{
		SchemaVersion:     "fieldfleet.history.v2",
		Event:             "pending",
		Cycle:             1,
		BeforeFingerprint: strings.Repeat("0", 64),
		RunPath:           filepath.ToSlash(filepath.Join("runs", memberID, "cycle-000001")),
		RecordedAt:        time.Unix(10, 0).UTC().Format(time.RFC3339Nano),
	}
	if _, err := appendHistory(historyPath, entry, ""); err != nil {
		t.Fatal(err)
	}
	eventPath := filepath.Join(historyPath, "00000000000000000001-0-pending.json")
	info, err := os.Lstat(eventPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0400 {
		t.Fatalf("history event mode = %04o, want 0400", info.Mode().Perm())
	}
	if err := os.Chmod(eventPath, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readHistory(historyPath, t.TempDir(), memberID); err == nil || !strings.Contains(err.Error(), "not read-only") {
		t.Fatalf("writable history event was accepted: %v", err)
	}
}

func TestManifestEnvelopeCoversEveryConfiguredPhase(t *testing.T) {
	if maxValidRunBytes >= maxManifestBytes {
		t.Fatalf("manifest envelope %d does not cover maximum contract-valid evidence %d", maxManifestBytes, maxValidRunBytes)
	}
}

func TestArtifactManifestDegradesBeyondDetailedFileLimit(t *testing.T) {
	runDir := t.TempDir()
	for index := 0; index <= maxManifestFiles; index++ {
		path := filepath.Join(runDir, fmt.Sprintf("artifact-%04d", index))
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	manifest, err := buildArtifactManifest(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if !manifest.Degraded || !manifest.Violations.HashFileLimit || len(manifest.Entries) != maxManifestFiles || !hexDigest(manifest.Tree.SHA256) {
		t.Fatalf("degraded manifest = %+v", manifest)
	}
}

func TestBuildPlanRedactsStateAndExecutablePaths(t *testing.T) {
	c := &config.Config{Members: []config.Member{{ID: "stable-canary", Track: "stable", StateDir: "/private/state", Upgrade: config.Command{Argv: []string{"/private/adapter"}}}}}
	raw, err := json.Marshal(BuildPlan(c))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "/private/") || !strings.Contains(string(raw), `"statePersistence":"standing"`) {
		t.Fatalf("plan was not redacted: %s", raw)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime caller unavailable")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}
