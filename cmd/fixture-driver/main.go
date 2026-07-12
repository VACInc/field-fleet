package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "fixture-driver:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("fixture-driver", flag.ContinueOnError)
	phase := fs.String("phase", "", "phase")
	stateDir := fs.String("state", "", "state directory")
	output := fs.String("output", "", "contract output")
	member := fs.String("member", "", "member")
	track := fs.String("track", "", "track")
	cycle := fs.Int("cycle", 0, "cycle")
	lane := fs.String("lane", "", "lane")
	channelMode := fs.String("channel-mode", "", "channel mode")
	engine := fs.String("engine", "", "engine")
	model := fs.String("model", "", "model")
	quant := fs.String("quantization", "", "quantization")
	toolCalling := fs.String("tool-calling", "", "tool calling")
	rejectEnv := fs.String("reject-env", "", "fail if this ambient variable is present")
	fail := fs.Bool("fail", false, "owned fixture failure")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *rejectEnv != "" {
		if _, present := os.LookupEnv(*rejectEnv); present {
			return fmt.Errorf("ambient environment leaked: %s", *rejectEnv)
		}
	}
	if *phase == "" || *stateDir == "" || *output == "" || *member == "" || *track == "" || *cycle < 1 {
		return errors.New("missing required fixture arguments")
	}
	if *phase == "upgrade" {
		statePath := filepath.Join(*stateDir, "accumulated-cycles.jsonl")
		f, err := os.OpenFile(statePath, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
		if err != nil {
			return err
		}
		raw, _ := json.Marshal(map[string]any{"cycle": *cycle, "member": *member, "track": *track})
		if _, err := f.Write(append(raw, '\n')); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	if *fail {
		return errors.New("owned fixture requested failure")
	}
	var contract any
	switch *phase {
	case "upgrade":
		runID := "fixture-" + strconv.Itoa(*cycle)
		reportName := "upgrade-report.json"
		report := kovaReport(runID, *track, "upgrade", *cycle)
		if err := writeContract(filepath.Join(filepath.Dir(*output), reportName), report); err != nil {
			return err
		}
		contract = map[string]any{"schemaVersion": "kova.run.receipt.v1", "generatedAt": time.Unix(int64(*cycle), 0).UTC().Format(time.RFC3339), "mode": "execution", "runId": runID, "reportPath": "private", "jsonPath": reportName, "summaryPath": "private", "summary": map[string]any{"total": 1, "statuses": map[string]int{"PASS": 1}}}
	case "smoke", "soak":
		contract = kovaReport("fixture-"+*phase+"-"+strconv.Itoa(*cycle), *track, *phase, *cycle)
	case "channel":
		contract = map[string]any{"fixtureId": *lane, "mode": "roundtrip", "providerId": "crabline-" + *channelMode, "fieldClass": *channelMode, "ok": true, "diagnostics": []string{"fixture evidence is private"}}
	case "provider":
		contract = map[string]any{"schemaVersion": "fieldfleet.provider.receipt.v1", "engine": *engine, "model": *model, "quantization": *quant, "toolCalling": *toolCalling, "ok": true}
	default:
		return fmt.Errorf("unknown phase %q", *phase)
	}
	return writeContract(*output, contract)
}

func kovaReport(runID, track, scenario string, cycle int) map[string]any {
	return map[string]any{
		"schemaVersion": "kova.report.v1", "generatedAt": time.Unix(int64(cycle), 0).UTC().Format(time.RFC3339),
		"runId": runID, "mode": "execution", "target": "runtime:" + track, "from": nil,
		"controls":        map[string]any{"repeat": 1, "parallel": 1, "auth": "skip"},
		"auth":            map[string]any{"schemaVersion": "kova.auth.report.v1", "requestedMode": "skip"},
		"state":           map[string]any{"id": "fixture", "title": "Owned Field Fleet fixture", "objective": "Exercise the adapter contract without external services."},
		"platform":        map[string]any{"os": runtime.GOOS, "arch": kovaArchitecture(), "release": "fixture", "node": nil},
		"targetCleanup":   nil,
		"networkFrontage": map[string]any{"schemaVersion": "kova.networkFrontage.v1", "mode": "port", "enabled": false, "allocations": []any{}},
		"performance":     map[string]any{"schemaVersion": "kova.performance.v1", "repeat": 1, "parallel": nil, "parallelContaminated": false, "groupCount": 1, "unstableGroupCount": 0, "profiledRunCount": 0},
		"baseline":        nil,
		"summary":         map[string]any{"total": 1, "statuses": map[string]int{"PASS": 1}},
		"records":         []any{kovaRecord(scenario, track)},
	}
}

func kovaArchitecture() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x64"
	case "386":
		return "ia32"
	default:
		return runtime.GOARCH
	}
}

func kovaRecord(scenario, track string) map[string]any {
	return map[string]any{
		"scenario": scenario, "surface": scenario, "title": "Owned fixture " + scenario,
		"status": "PASS", "target": "runtime:" + track,
		"state":       map[string]any{"id": "fixture", "title": "Owned Field Fleet fixture"},
		"repeat":      map[string]any{"index": 1, "total": 1},
		"likelyOwner": "Field Fleet", "cleanup": "destroyed",
		"measurements": map[string]any{"durationMs": 1, "resourceMeasurementScope": "harness"},
		"evidenceLedger": map[string]any{
			"schemaVersion": "kova.evidenceLedger.v1",
			"completeness":  "complete",
			"summary":       map[string]any{"required": 1, "byStatus": map[string]int{"passed": 1}},
			"entries":       []any{map[string]any{"id": scenario + "-receipt", "required": true, "status": "passed", "summary": "owned fixture receipt captured"}},
		},
	}
}

func writeContract(path string, contract any) error {
	raw, err := json.Marshal(contract)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
