package contracts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCurrentKovaReportAndReceiptContracts(t *testing.T) {
	t.Parallel()
	report := kovaTestReport("kova-1", "smoke", "PASS")
	result, err := Validate("kova.report.v1", report)
	if err != nil || result.Status != "PASS" || result.Count != 1 {
		t.Fatalf("report: result=%+v err=%v", result, err)
	}
	receipt := []byte(`{"schemaVersion":"kova.run.receipt.v1","generatedAt":"2026-07-10T00:00:00Z","mode":"execution","runId":"kova-1","reportPath":"report.md","jsonPath":"report.json","summary":{"total":1,"statuses":{"PASS":1}}}`)
	result, err = Validate("kova.run.receipt.v1", receipt)
	if err != nil || result.Status != "PASS" {
		t.Fatalf("receipt: result=%+v err=%v", result, err)
	}
}

func TestReviewedUpstreamKovaPassFixture(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "kova", "upstream-pass-2b02b7d.json"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := Validate("kova.report.v1", raw)
	if err != nil || result.Status != "PASS" || result.Count != 1 {
		t.Fatalf("upstream fixture: result=%+v err=%v", result, err)
	}
}

func TestHistoricalFieldFleetReportCompatibility(t *testing.T) {
	t.Parallel()
	legacy := []byte(`{"schemaVersion":"kova.report.v1","generatedAt":"2026-07-10T00:00:00Z","runId":"field-fleet-stable-canary-000001","mode":"execution","target":"runtime:stable","summary":{"total":1,"statuses":{"PASS":1}},"records":[{"scenario":"field-fleet-smoke","status":"PASS","target":"runtime:stable","evidenceLedger":{"schemaVersion":"kova.evidenceLedger.v1","completeness":"complete","summary":{"required":1,"byStatus":{"passed":1}},"entries":[{"id":"smoke-receipt","required":true,"status":"passed","summary":"receipt captured"}]}}],"fieldFleet":{"schemaVersion":"fieldfleet.evidence.v1"}}`)
	if _, err := Validate("kova.report.v1", legacy); err == nil {
		t.Fatal("legacy envelope unexpectedly passed current adapter validation")
	}
	result, err := ValidateHistoricalKovaReport(legacy)
	if err != nil || result.Status != "PASS" {
		t.Fatalf("immutable legacy report was not readable: result=%+v err=%v", result, err)
	}
}

func TestCurrentCrablineSingleAndSuiteContracts(t *testing.T) {
	t.Parallel()
	single := []byte(`{"diagnostics":[],"fixtureId":"telegram-roundtrip","mode":"roundtrip","ok":true,"providerId":"telegram"}`)
	result, err := Validate("crabline.result.v1", single)
	if err != nil || result.Status != "PASS" {
		t.Fatalf("single: result=%+v err=%v", result, err)
	}
	suite := []byte(`{"results":[{"diagnostics":[],"fixtureId":"a","mode":"probe","ok":true,"providerId":"loopback"},{"diagnostics":["private"],"failureKind":"timeout","fixtureId":"b","mode":"roundtrip","ok":false,"providerId":"telegram"}],"totalPassed":1}`)
	result, err = Validate("crabline.result.v1", suite)
	if err != nil || result.Status != "FAIL" || result.Count != 2 {
		t.Fatalf("suite: result=%+v err=%v", result, err)
	}
}

func TestHostedProviderReceipt(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"schemaVersion":"fieldfleet.provider.receipt.v1","engine":"hosted","model":"MiniMax-M3","quantization":"provider-managed","toolCalling":"native","ok":true}`)
	result, err := Validate("fieldfleet.provider.receipt.v1", raw)
	if err != nil || result.Status != "PASS" || result.Engine != "hosted" || result.Model != "MiniMax-M3" {
		t.Fatalf("hosted receipt: result=%+v err=%v", result, err)
	}
}

func TestCrablineFieldClassBinding(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"diagnostics":[],"fieldClass":"mock","fixtureId":"owned-roundtrip","mode":"roundtrip","ok":true,"providerId":"crabline-mock"}`)
	result, err := Validate("crabline.result.v1", raw)
	if err != nil {
		t.Fatal(err)
	}
	if !result.MatchesCrabline("owned-roundtrip", "crabline-mock", "roundtrip", "mock") {
		t.Fatal("matching field class was not bound")
	}
	if result.MatchesCrabline("owned-roundtrip", "crabline-mock", "roundtrip", "live") {
		t.Fatal("mock evidence was accepted for a live lane")
	}
}

func TestRejectsContractDrift(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ contract, raw string }{
		{"kova.report.v1", `{"schemaVersion":"kova.report.v2"}`},
		{"kova.run.receipt.v1", `{"schemaVersion":"kova.run.receipt.v1"}`},
		{"crabline.result.v1", `{"fixtureId":"x","mode":"probe","ok":"yes","providerId":"x","diagnostics":[]}`},
	} {
		if _, err := Validate(tc.contract, []byte(tc.raw)); err == nil {
			t.Fatalf("expected %s drift rejection", tc.contract)
		}
	}
}

func TestRejectsTrailingJSONAndDishonestSummaries(t *testing.T) {
	t.Parallel()
	if _, err := Validate("kova.report.v1", []byte(`{"schemaVersion":"kova.report.v1"} {}`)); err == nil {
		t.Fatal("expected trailing JSON rejection")
	}
	if _, err := Validate("crabline.result.v1", []byte(`{"fixtureId":"a","fixtureId":"b","mode":"probe","ok":true,"providerId":"loopback","diagnostics":[]}`)); err == nil {
		t.Fatal("expected duplicate JSON key rejection")
	}
	dishonestKova := []byte(`{"schemaVersion":"kova.report.v1","generatedAt":"2026-07-10T00:00:00Z","runId":"kova-1","mode":"execution","target":"runtime:stable","summary":{"total":1,"statuses":{"PASS":1}},"records":[{"scenario":"smoke","status":"FAIL"}]}`)
	if _, err := Validate("kova.report.v1", dishonestKova); err == nil {
		t.Fatal("expected Kova record-summary mismatch rejection")
	}
	dishonestCrabline := []byte(`{"results":[{"diagnostics":[],"fixtureId":"a","mode":"probe","ok":false,"providerId":"loopback"}],"totalPassed":1}`)
	if _, err := Validate("crabline.result.v1", dishonestCrabline); err == nil {
		t.Fatal("expected Crabline pass-count mismatch rejection")
	}
}

func TestRequiredKovaPhaseDoesNotTreatSkippedAsPass(t *testing.T) {
	t.Parallel()
	receipt := []byte(`{"schemaVersion":"kova.run.receipt.v1","generatedAt":"2026-07-10T00:00:00Z","mode":"execution","runId":"kova-1","reportPath":"report.md","jsonPath":"report.json","summary":{"total":1,"statuses":{"SKIPPED":1}}}`)
	result, err := Validate("kova.run.receipt.v1", receipt)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "SKIPPED" {
		t.Fatalf("status=%s want SKIPPED", result.Status)
	}
}

func TestKovaAggregateStatusPreservesEvidenceClass(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"FAIL", "INCOMPLETE", "BLOCKED", "SKIPPED", "DRY-RUN"} {
		result, err := Validate("kova.report.v1", kovaTestReport("kova-"+strings.ToLower(status), "smoke", status))
		if err != nil || result.Status != status {
			t.Fatalf("status %s collapsed: result=%+v err=%v", status, result, err)
		}
	}
}

func TestKovaReceiptFileIsBoundToContainedReport(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	report := kovaTestReport("kova-1", "upgrade", "PASS")
	if err := os.WriteFile(filepath.Join(dir, "report.json"), report, 0600); err != nil {
		t.Fatal(err)
	}
	receiptPath := filepath.Join(dir, "receipt.json")
	receipt := []byte(`{"schemaVersion":"kova.run.receipt.v1","generatedAt":"2026-07-10T00:00:00Z","mode":"execution","runId":"kova-1","reportPath":"report.md","jsonPath":"report.json","summary":{"total":1,"statuses":{"PASS":1}}}`)
	if err := os.WriteFile(receiptPath, receipt, 0600); err != nil {
		t.Fatal(err)
	}
	result, err := ValidateFile("kova.run.receipt.v1", receiptPath)
	if err != nil || result.Target != "runtime:stable" || result.Status != "PASS" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	contradictoryReport := kovaTestReport("kova-2", "upgrade", "BLOCKED")
	if err := os.WriteFile(filepath.Join(dir, "contradictory-report.json"), contradictoryReport, 0600); err != nil {
		t.Fatal(err)
	}
	contradictoryReceipt := []byte(`{"schemaVersion":"kova.run.receipt.v1","generatedAt":"2026-07-10T00:00:00Z","mode":"execution","runId":"kova-2","reportPath":"report.md","jsonPath":"contradictory-report.json","summary":{"total":1,"statuses":{"FAIL":1}}}`)
	contradictoryPath := filepath.Join(dir, "contradictory-receipt.json")
	if err := os.WriteFile(contradictoryPath, contradictoryReceipt, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateFile("kova.run.receipt.v1", contradictoryPath); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("contradictory receipt/report summaries were accepted: %v", err)
	}

	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, report, 0600); err != nil {
		t.Fatal(err)
	}
	escape := []byte(`{"schemaVersion":"kova.run.receipt.v1","generatedAt":"2026-07-10T00:00:00Z","mode":"execution","runId":"kova-1","reportPath":"report.md","jsonPath":"../outside.json","summary":{"total":1,"statuses":{"PASS":1}}}`)
	escapePath := filepath.Join(dir, "escape.json")
	if err := os.WriteFile(escapePath, escape, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateFile("kova.run.receipt.v1", escapePath); err == nil {
		t.Fatal("expected escaping receipt report rejection")
	}
}

func kovaTestReport(runID, scenario, status string) []byte {
	ledgerStatus := "passed"
	completeness := "complete"
	if status != "PASS" {
		ledgerStatus = "missing"
		completeness = "incomplete"
	}
	report := map[string]any{
		"schemaVersion": "kova.report.v1", "generatedAt": "2026-07-10T00:00:00Z", "runId": runID,
		"mode": "execution", "target": "runtime:stable", "from": nil,
		"controls":        map[string]any{"repeat": 1},
		"auth":            map[string]any{"requestedMode": "skip"},
		"state":           map[string]any{"id": "fixture", "title": "Fixture", "objective": "Owned validation fixture"},
		"platform":        map[string]any{"os": "linux", "arch": "amd64", "release": "fixture", "node": nil},
		"networkFrontage": map[string]any{"schemaVersion": "kova.networkFrontage.v1", "mode": "port", "enabled": false},
		"performance":     map[string]any{"schemaVersion": "kova.performance.v1", "repeat": 1},
		"summary":         map[string]any{"total": 1, "statuses": map[string]int{status: 1}},
		"records": []any{map[string]any{
			"scenario": scenario, "surface": scenario, "title": "Fixture " + scenario, "status": status,
			"target": "runtime:stable", "state": map[string]any{"id": "fixture", "title": "Fixture"},
			"repeat": map[string]any{"index": 1, "total": 1}, "cleanup": "destroyed", "measurements": map[string]any{},
			"evidenceLedger": map[string]any{
				"schemaVersion": "kova.evidenceLedger.v1", "completeness": completeness,
				"summary": map[string]any{"required": 1, "byStatus": map[string]int{ledgerStatus: 1}},
				"entries": []any{map[string]any{"id": scenario + "-receipt", "required": true, "status": ledgerStatus, "summary": "receipt captured"}},
			},
		}},
	}
	raw, err := json.Marshal(report)
	if err != nil {
		panic(err)
	}
	return raw
}
