package contracts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/VACInc/field-fleet/internal/jsonstrict"
)

const maxContractBytes = 8 << 20

type Result struct {
	Status           string
	StatusCounts     map[string]int
	Count            int
	Engine           string
	Model            string
	Quantization     string
	ToolCalling      string
	Mode             string
	RunID            string
	Target           string
	JSONPath         string
	FixtureIDs       []string
	ProviderIDs      []string
	CrablineModes    []string
	FieldClasses     []string
	SHA256           string
	Bytes            int64
	ReferencedSHA256 string
}

func ValidateFile(contract, path string) (Result, error) {
	file, err := openContractNoFollow(path)
	if err != nil {
		return Result{}, fmt.Errorf("open %s contract: %w", contract, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return Result{}, fmt.Errorf("inspect %s contract: %w", contract, err)
	}
	if !info.Mode().IsRegular() {
		return Result{}, fmt.Errorf("%s contract is not a regular private artifact", contract)
	}
	if info.Mode().Perm()&0077 != 0 {
		return Result{}, fmt.Errorf("%s contract permissions must not allow group or other access", contract)
	}
	if info.Size() > maxContractBytes {
		return Result{}, fmt.Errorf("%s contract exceeds %d bytes", contract, maxContractBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxContractBytes+1))
	if err != nil {
		return Result{}, fmt.Errorf("read %s contract: %w", contract, err)
	}
	if len(raw) > maxContractBytes {
		return Result{}, fmt.Errorf("%s contract exceeds %d bytes", contract, maxContractBytes)
	}
	result, err := Validate(contract, raw)
	if err != nil {
		return Result{}, err
	}
	digest := sha256.Sum256(raw)
	result.SHA256 = hex.EncodeToString(digest[:])
	result.Bytes = int64(len(raw))
	if contract != "kova.run.receipt.v1" {
		return result, nil
	}
	reportPath, err := containedReceiptPath(filepath.Dir(path), result.JSONPath)
	if err != nil {
		return Result{}, err
	}
	report, err := ValidateFile("kova.report.v1", reportPath)
	if err != nil {
		return Result{}, fmt.Errorf("validate Kova receipt report: %w", err)
	}
	if report.RunID != result.RunID || report.Mode != result.Mode || report.Status != result.Status || report.Count != result.Count || !sameStatusCounts(report.StatusCounts, result.StatusCounts) {
		return Result{}, errors.New("Kova receipt does not match its referenced report")
	}
	result.Target = report.Target
	result.ReferencedSHA256 = report.SHA256
	return result, nil
}

func Validate(contract string, raw []byte) (Result, error) {
	value, err := decodeContractObject(raw)
	if err != nil {
		return Result{}, err
	}
	switch contract {
	case "kova.report.v1":
		return validateKovaReport(value)
	case "kova.run.receipt.v1":
		return validateKovaReceipt(value)
	case "crabline.result.v1":
		return validateCrabline(value)
	case "fieldfleet.provider.receipt.v1":
		return validateProvider(value)
	default:
		return Result{}, fmt.Errorf("unsupported contract %q", contract)
	}
}

// ValidateHistoricalKovaReport accepts the reduced report envelope emitted by
// earlier Field Fleet builds. It is deliberately limited to reports carrying
// Field Fleet's extension and is used only after the append-only history hash
// has authenticated the immutable report bytes.
func ValidateHistoricalKovaReport(raw []byte) (Result, error) {
	value, err := decodeContractObject(raw)
	if err != nil {
		return Result{}, err
	}
	if result, strictErr := validateKovaReport(value); strictErr == nil {
		return result, nil
	}
	extension, ok := value["fieldFleet"].(map[string]any)
	if !ok || stringField(extension, "schemaVersion") != "fieldfleet.evidence.v1" {
		return Result{}, errors.New("legacy Kova report is not a Field Fleet artifact")
	}
	return validateKovaReportShape(value, false)
}

func decodeContractObject(raw []byte) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > maxContractBytes {
		return nil, fmt.Errorf("contract JSON must be 1..%d bytes", maxContractBytes)
	}
	if err := jsonstrict.RejectDuplicateKeys(raw); err != nil {
		return nil, err
	}
	var value map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("invalid JSON: trailing value")
		}
		return nil, fmt.Errorf("invalid JSON trailing data: %w", err)
	}
	return value, nil
}

func validateKovaReport(v map[string]any) (Result, error) {
	return validateKovaReportShape(v, true)
}

func validateKovaReportShape(v map[string]any, canonical bool) (Result, error) {
	if stringField(v, "schemaVersion") != "kova.report.v1" {
		return Result{}, errors.New("Kova report schemaVersion mismatch")
	}
	generatedAt := stringField(v, "generatedAt")
	mode := stringField(v, "mode")
	runID := stringField(v, "runId")
	target := stringField(v, "target")
	if _, err := time.Parse(time.RFC3339Nano, generatedAt); err != nil || !validMode(mode) || !safeIdentity(runID) || !safeIdentity(target) {
		return Result{}, errors.New("Kova report missing required identity fields")
	}
	if canonical {
		controls, ok := v["controls"].(map[string]any)
		repeat, repeatOK := intField(controls, "repeat")
		if !ok || !repeatOK || repeat < 1 {
			return Result{}, errors.New("Kova report controls.repeat is invalid")
		}
		auth, ok := v["auth"].(map[string]any)
		authMode := stringField(auth, "requestedMode")
		if authMode == "" {
			authMode = stringField(auth, "mode")
		}
		if !ok || authMode != "mock" && authMode != "live" && authMode != "skip" {
			return Result{}, errors.New("Kova report auth mode is invalid")
		}
		platform, ok := v["platform"].(map[string]any)
		if !ok || stringField(platform, "os") == "" || stringField(platform, "arch") == "" || stringField(platform, "release") == "" {
			return Result{}, errors.New("Kova report platform is invalid")
		}
		frontage, ok := v["networkFrontage"].(map[string]any)
		if !ok || stringField(frontage, "schemaVersion") != "kova.networkFrontage.v1" || stringField(frontage, "mode") == "" {
			return Result{}, errors.New("Kova report network frontage is invalid")
		}
		if _, ok := frontage["enabled"].(bool); !ok {
			return Result{}, errors.New("Kova report network frontage enabled flag is invalid")
		}
		performance, ok := v["performance"].(map[string]any)
		performanceRepeat, performanceRepeatOK := intField(performance, "repeat")
		if !ok || stringField(performance, "schemaVersion") != "kova.performance.v1" || !performanceRepeatOK || performanceRepeat < 1 {
			return Result{}, errors.New("Kova report performance summary is invalid")
		}
	}
	summary, ok := v["summary"].(map[string]any)
	if !ok {
		return Result{}, errors.New("Kova report missing summary")
	}
	total, ok := intField(summary, "total")
	if !ok || total < 1 {
		return Result{}, errors.New("Kova report summary.total is invalid")
	}
	if _, ok := v["records"].([]any); !ok {
		return Result{}, errors.New("Kova report records must be an array")
	}
	records := v["records"].([]any)
	if len(records) != total {
		return Result{}, errors.New("Kova report summary.total does not match records")
	}
	if err := validateStatuses(summary, total); err != nil {
		return Result{}, err
	}
	recordCounts := map[string]int{}
	for _, item := range records {
		record, ok := item.(map[string]any)
		if !ok || !safeIdentity(stringField(record, "scenario")) || !validStatus(stringField(record, "status")) || stringField(record, "target") != "" && stringField(record, "target") != target {
			return Result{}, errors.New("Kova report record identity or status is invalid")
		}
		if canonical {
			state, stateOK := record["state"].(map[string]any)
			recordRepeat, recordRepeatOK := record["repeat"].(map[string]any)
			index, indexOK := intField(recordRepeat, "index")
			totalRepeats, totalOK := intField(recordRepeat, "total")
			_, measurementsOK := record["measurements"].(map[string]any)
			if stringField(record, "surface") == "" || stringField(record, "title") == "" || !stateOK || stringField(state, "id") == "" || !recordRepeatOK || !indexOK || !totalOK || index < 1 || totalRepeats < index || !measurementsOK || stringField(record, "cleanup") == "" {
				return Result{}, errors.New("Kova report record state, repeat, measurements, or cleanup is invalid")
			}
		}
		recordCounts[stringField(record, "status")]++
		if err := validateEvidenceLedger(record, stringField(record, "status")); err != nil {
			return Result{}, err
		}
	}
	statuses := summary["statuses"].(map[string]any)
	for _, status := range []string{"PASS", "FAIL", "INCOMPLETE", "BLOCKED", "SKIPPED", "DRY-RUN"} {
		declared, _ := intField(statuses, status)
		if declared != recordCounts[status] {
			return Result{}, errors.New("Kova report summary.statuses does not match records")
		}
	}
	return Result{Status: statusFromSummary(summary, total), StatusCounts: statusCounts(summary), Count: total, Mode: mode, RunID: runID, Target: target}, nil
}

func validateKovaReceipt(v map[string]any) (Result, error) {
	if stringField(v, "schemaVersion") != "kova.run.receipt.v1" {
		return Result{}, errors.New("Kova receipt schemaVersion mismatch")
	}
	mode := stringField(v, "mode")
	runID := stringField(v, "runId")
	jsonPath := stringField(v, "jsonPath")
	generatedAt := stringField(v, "generatedAt")
	reportPath := stringField(v, "reportPath")
	if _, err := time.Parse(time.RFC3339Nano, generatedAt); err != nil || !validMode(mode) || !safeIdentity(runID) || !safePathValue(jsonPath) || !safePathValue(reportPath) {
		return Result{}, errors.New("Kova receipt missing mode, runId, or jsonPath")
	}
	summary, ok := v["summary"].(map[string]any)
	if !ok {
		return Result{}, errors.New("Kova receipt missing summary")
	}
	total, ok := intField(summary, "total")
	if !ok || total < 1 {
		return Result{}, errors.New("Kova receipt summary.total is invalid")
	}
	if err := validateStatuses(summary, total); err != nil {
		return Result{}, err
	}
	return Result{Status: statusFromSummary(summary, total), StatusCounts: statusCounts(summary), Count: total, Mode: mode, RunID: runID, JSONPath: jsonPath}, nil
}

func validateEvidenceLedger(record map[string]any, recordStatus string) error {
	ledger, ok := record["evidenceLedger"].(map[string]any)
	if !ok || stringField(ledger, "schemaVersion") != "kova.evidenceLedger.v1" {
		return errors.New("Kova report record is missing its evidence ledger")
	}
	completeness := stringField(ledger, "completeness")
	if completeness != "complete" && completeness != "incomplete" && completeness != "not-evaluated" {
		return errors.New("Kova report evidence ledger completeness is invalid")
	}
	summary, ok := ledger["summary"].(map[string]any)
	if !ok {
		return errors.New("Kova report evidence ledger summary is invalid")
	}
	required, ok := intField(summary, "required")
	if !ok || required < 1 {
		return errors.New("Kova report evidence ledger has no required proof")
	}
	byStatus, ok := summary["byStatus"].(map[string]any)
	if !ok {
		return errors.New("Kova report evidence ledger status summary is invalid")
	}
	entries, ok := ledger["entries"].([]any)
	if !ok || len(entries) == 0 {
		return errors.New("Kova report evidence ledger entries are missing")
	}
	actual := map[string]int{}
	requiredCount := 0
	requiredPassed := 0
	for _, item := range entries {
		entry, ok := item.(map[string]any)
		if !ok || !safeIdentity(stringField(entry, "id")) || !safeIdentity(stringField(entry, "summary")) {
			return errors.New("Kova report evidence ledger entry is invalid")
		}
		status := stringField(entry, "status")
		if status != "passed" && status != "failed" && status != "missing" && status != "skipped" {
			return errors.New("Kova report evidence ledger entry status is invalid")
		}
		isRequired, ok := entry["required"].(bool)
		if !ok {
			return errors.New("Kova report evidence ledger entry required flag is invalid")
		}
		actual[status]++
		if isRequired {
			requiredCount++
			if status == "passed" {
				requiredPassed++
			}
		}
	}
	if requiredCount != required {
		return errors.New("Kova report evidence ledger required count does not match entries")
	}
	for _, status := range []string{"passed", "failed", "missing", "skipped"} {
		declared, _ := intField(byStatus, status)
		if declared != actual[status] {
			return errors.New("Kova report evidence ledger status summary does not match entries")
		}
	}
	if recordStatus == "PASS" && (completeness != "complete" || requiredPassed != required) {
		return errors.New("passing Kova record lacks complete required evidence")
	}
	return nil
}

func validateCrabline(v map[string]any) (Result, error) {
	if results, ok := v["results"].([]any); ok {
		passed, ok := intField(v, "totalPassed")
		if !ok || len(results) == 0 || passed < 0 || passed > len(results) {
			return Result{}, errors.New("Crabline suite totalPassed is invalid")
		}
		actualPassed := 0
		fixtureIDs := make([]string, 0, len(results))
		providerIDs := make([]string, 0, len(results))
		modes := make([]string, 0, len(results))
		fieldClasses := make([]string, 0, len(results))
		seenFixtures := map[string]bool{}
		for _, item := range results {
			entry, ok := item.(map[string]any)
			if !ok {
				return Result{}, errors.New("Crabline suite result is invalid")
			}
			if err := validateCrablineSingle(entry); err != nil {
				return Result{}, err
			}
			if ok, _ := entry["ok"].(bool); ok {
				actualPassed++
			}
			fixtureID := stringField(entry, "fixtureId")
			if seenFixtures[fixtureID] {
				return Result{}, errors.New("Crabline suite contains duplicate fixtureId")
			}
			seenFixtures[fixtureID] = true
			fixtureIDs = append(fixtureIDs, fixtureID)
			providerIDs = append(providerIDs, stringField(entry, "providerId"))
			modes = append(modes, stringField(entry, "mode"))
			fieldClasses = append(fieldClasses, stringField(entry, "fieldClass"))
		}
		if passed != actualPassed {
			return Result{}, errors.New("Crabline suite totalPassed does not match results")
		}
		status := "PASS"
		if passed != len(results) {
			status = "FAIL"
		}
		return Result{Status: status, Count: len(results), FixtureIDs: fixtureIDs, ProviderIDs: providerIDs, CrablineModes: modes, FieldClasses: fieldClasses}, nil
	}
	if err := validateCrablineSingle(v); err != nil {
		return Result{}, err
	}
	status := "FAIL"
	if ok, _ := v["ok"].(bool); ok {
		status = "PASS"
	}
	return Result{Status: status, Count: 1, FixtureIDs: []string{stringField(v, "fixtureId")}, ProviderIDs: []string{stringField(v, "providerId")}, CrablineModes: []string{stringField(v, "mode")}, FieldClasses: []string{stringField(v, "fieldClass")}}, nil
}

func (result Result) MatchesCrabline(fixtureID, providerID, mode, fieldClass string) bool {
	for i := range result.FixtureIDs {
		if i < len(result.ProviderIDs) && i < len(result.CrablineModes) && i < len(result.FieldClasses) && result.FixtureIDs[i] == fixtureID && result.ProviderIDs[i] == providerID && result.CrablineModes[i] == mode && result.FieldClasses[i] == fieldClass {
			return true
		}
	}
	return false
}

func validateCrablineSingle(v map[string]any) error {
	if stringField(v, "fixtureId") == "" || stringField(v, "mode") == "" || stringField(v, "providerId") == "" {
		return errors.New("Crabline result missing fixtureId, mode, or providerId")
	}
	if _, ok := v["ok"].(bool); !ok {
		return errors.New("Crabline result ok must be boolean")
	}
	if _, ok := v["diagnostics"].([]any); !ok {
		return errors.New("Crabline result diagnostics must be an array")
	}
	for _, diagnostic := range v["diagnostics"].([]any) {
		if _, ok := diagnostic.(string); !ok {
			return errors.New("Crabline diagnostics entries must be strings")
		}
	}
	mode := stringField(v, "mode")
	if mode != "probe" && mode != "send" && mode != "roundtrip" && mode != "agent" {
		return errors.New("Crabline result mode is invalid")
	}
	fieldClass := stringField(v, "fieldClass")
	if fieldClass != "" && fieldClass != "mock" && fieldClass != "live" {
		return errors.New("Crabline result fieldClass is invalid")
	}
	return nil
}

func validateProvider(v map[string]any) (Result, error) {
	if stringField(v, "schemaVersion") != "fieldfleet.provider.receipt.v1" {
		return Result{}, errors.New("provider receipt schemaVersion mismatch")
	}
	for _, field := range []string{"engine", "model", "quantization", "toolCalling"} {
		if stringField(v, field) == "" {
			return Result{}, fmt.Errorf("provider receipt missing %s", field)
		}
	}
	engine := stringField(v, "engine")
	if engine != "ollama" && engine != "vllm" && engine != "llama.cpp" && engine != "hosted" {
		return Result{}, errors.New("provider receipt engine is invalid")
	}
	toolCalling := stringField(v, "toolCalling")
	if toolCalling != "native" && toolCalling != "prompt" && toolCalling != "none" {
		return Result{}, errors.New("provider receipt toolCalling is invalid")
	}
	ok, valid := v["ok"].(bool)
	if !valid {
		return Result{}, errors.New("provider receipt ok must be boolean")
	}
	status := "FAIL"
	if ok {
		status = "PASS"
	}
	return Result{Status: status, Count: 1, Engine: stringField(v, "engine"), Model: stringField(v, "model"), Quantization: stringField(v, "quantization"), ToolCalling: stringField(v, "toolCalling")}, nil
}

func stringField(v map[string]any, key string) string {
	s, _ := v[key].(string)
	return s
}

func intField(v map[string]any, key string) (int, bool) {
	n, ok := v[key].(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	if err != nil || i < math.MinInt || i > math.MaxInt {
		return 0, false
	}
	return int(i), true
}

func statusFromSummary(summary map[string]any, total int) string {
	statuses, ok := summary["statuses"].(map[string]any)
	if !ok {
		return "FAIL"
	}
	passed, ok := intField(statuses, "PASS")
	if ok && passed == total {
		return "PASS"
	}
	// Match Kova's report-decision precedence when a multi-record adapter
	// report needs one phase status.
	for _, status := range []string{"BLOCKED", "INCOMPLETE", "FAIL", "DRY-RUN", "SKIPPED"} {
		if count, valid := intField(statuses, status); valid && count > 0 {
			return status
		}
	}
	return "FAIL"
}

func statusCounts(summary map[string]any) map[string]int {
	statuses, _ := summary["statuses"].(map[string]any)
	result := map[string]int{}
	for _, status := range []string{"PASS", "FAIL", "INCOMPLETE", "BLOCKED", "SKIPPED", "DRY-RUN"} {
		result[status], _ = intField(statuses, status)
	}
	return result
}

func sameStatusCounts(left, right map[string]int) bool {
	for _, status := range []string{"PASS", "FAIL", "INCOMPLETE", "BLOCKED", "SKIPPED", "DRY-RUN"} {
		if left[status] != right[status] {
			return false
		}
	}
	return true
}

func validStatus(status string) bool {
	switch status {
	case "PASS", "FAIL", "INCOMPLETE", "BLOCKED", "SKIPPED", "DRY-RUN":
		return true
	default:
		return false
	}
}

func validateStatuses(summary map[string]any, total int) error {
	statuses, ok := summary["statuses"].(map[string]any)
	if !ok {
		return errors.New("summary.statuses is invalid")
	}
	sum := 0
	for status := range statuses {
		if !validStatus(status) {
			return fmt.Errorf("summary contains invalid status %q", status)
		}
		n, ok := intField(statuses, status)
		if !ok || n < 0 {
			return fmt.Errorf("summary status %q count is invalid", status)
		}
		sum += n
	}
	if sum != total {
		return errors.New("summary status counts do not equal total")
	}
	return nil
}

func validMode(mode string) bool {
	return mode == "execution" || mode == "dry-run"
}

func safeIdentity(value string) bool {
	if value == "" || len(value) > 256 {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func safePathValue(value string) bool {
	if value == "" || len(value) > 4096 {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func containedReceiptPath(base, raw string) (string, error) {
	candidate := raw
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(base, candidate)
	}
	candidate = filepath.Clean(candidate)
	rel, err := filepath.Rel(base, candidate)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("Kova receipt jsonPath must stay inside the private phase artifact directory")
	}
	current := base
	for _, component := range strings.Split(rel, string(filepath.Separator)) {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil {
			return "", fmt.Errorf("inspect Kova receipt jsonPath: %w", err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("Kova receipt jsonPath contains a symlink")
		}
	}
	return candidate, nil
}
