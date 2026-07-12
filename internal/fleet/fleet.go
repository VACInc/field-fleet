package fleet

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"html/template"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/VACInc/field-fleet/internal/config"
	"github.com/VACInc/field-fleet/internal/contracts"
	"github.com/VACInc/field-fleet/internal/safety"
)

const (
	ReportSchema       = "kova.report.v1"
	ExtensionSchema    = "fieldfleet.evidence.v1"
	KovaReviewedCommit = "2b02b7d33418db0c6952c4cf8fe8a608e7964859"
	reportFormatV2     = "fieldfleet.report.v2"
	maxCapturedBytes   = 1 << 20
	maxReportBytes     = 8 << 20
	maxHistoryBytes    = 16 << 20
	maxHistoryLine     = 16 << 10
	// Configuration permits at most 19 phases. Each may retain an 8 MiB
	// contract plus two 1 MiB streams, and upgrade may retain one extra 8 MiB
	// referenced report, so every contract-valid run fits below this bound.
	maxManifestBytes = 256 << 20
	maxManifestFiles = 512
	maxMemberPhases  = 3 + config.MaxChannelLanesPerMember + config.MaxProviderLanesPerMember
	maxValidRunBytes = maxMemberPhases*(maxReportBytes+2*maxCapturedBytes) + maxReportBytes
)

type Plan struct {
	SchemaVersion string       `json:"schemaVersion"`
	Mode          string       `json:"mode"`
	PhaseOrder    []string     `json:"phaseOrder"`
	Members       []PlanMember `json:"members"`
}

type PlanMember struct {
	ID        string         `json:"id"`
	Track     string         `json:"track"`
	State     string         `json:"statePersistence"`
	Channels  []PlanChannel  `json:"channels"`
	Providers []PlanProvider `json:"providers"`
}

type PlanChannel struct {
	ID           string `json:"id"`
	Mode         string `json:"mode"`
	ProviderID   string `json:"providerId"`
	CrablineMode string `json:"crablineMode"`
}

type PlanProvider struct {
	ID           string `json:"id"`
	Engine       string `json:"engine"`
	Model        string `json:"model"`
	Quantization string `json:"quantization"`
	ToolCalling  string `json:"toolCalling"`
}

type Report struct {
	SchemaVersion   string            `json:"schemaVersion"`
	GeneratedAt     string            `json:"generatedAt"`
	RunID           string            `json:"runId"`
	OutputPaths     map[string]string `json:"outputPaths"`
	Mode            string            `json:"mode"`
	Profile         any               `json:"profile"`
	Target          string            `json:"target"`
	From            any               `json:"from"`
	Controls        ReportControls    `json:"controls"`
	Auth            AuthReport        `json:"auth"`
	State           ReportState       `json:"state"`
	Platform        ReportPlatform    `json:"platform"`
	TargetCleanup   any               `json:"targetCleanup"`
	NetworkFrontage NetworkFrontage   `json:"networkFrontage"`
	Performance     Performance       `json:"performance"`
	Baseline        any               `json:"baseline"`
	Gate            any               `json:"gate"`
	Summary         Summary           `json:"summary"`
	Records         []Record          `json:"records"`
	FieldFleet      Evidence          `json:"fieldFleet"`
}

type ReportControls struct {
	Repeat          int             `json:"repeat"`
	Parallel        int             `json:"parallel"`
	Auth            string          `json:"auth"`
	NetworkFrontage NetworkFrontage `json:"networkFrontage"`
}

type AuthReport struct {
	SchemaVersion   string            `json:"schemaVersion"`
	RequestedMode   string            `json:"requestedMode"`
	ModelID         any               `json:"modelId"`
	CredentialStore CredentialSummary `json:"credentialStore"`
	Live            LiveAuthSummary   `json:"live"`
}

type CredentialSummary struct {
	SchemaVersion string `json:"schemaVersion"`
	Home          any    `json:"home"`
}

type LiveAuthSummary struct {
	Available            bool     `json:"available"`
	ProviderID           any      `json:"providerId"`
	Method               string   `json:"method"`
	ExternalCLI          any      `json:"externalCli"`
	Verification         any      `json:"verification"`
	EnvVars              []string `json:"envVars"`
	Reason               string   `json:"reason"`
	EnvironmentDependent bool     `json:"environmentDependent"`
}

type NetworkFrontage struct {
	SchemaVersion string `json:"schemaVersion"`
	Mode          string `json:"mode"`
	Enabled       bool   `json:"enabled"`
	Requested     any    `json:"requested,omitempty"`
	WorkerID      any    `json:"workerId,omitempty"`
	Allocations   []any  `json:"allocations"`
}

type ReportState struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Objective string `json:"objective"`
}

type ReportPlatform struct {
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Release string `json:"release"`
	Node    any    `json:"node"`
}

type Performance struct {
	SchemaVersion              string `json:"schemaVersion"`
	Repeat                     int    `json:"repeat"`
	Parallel                   any    `json:"parallel"`
	ParallelContaminated       bool   `json:"parallelContaminated"`
	GroupCount                 int    `json:"groupCount"`
	UnstableGroupCount         int    `json:"unstableGroupCount"`
	ProfiledRunCount           int    `json:"profiledRunCount"`
	BaselineRegressionCount    any    `json:"baselineRegressionCount"`
	MissingBaselineCount       any    `json:"missingBaselineCount"`
	BaselineReviewOK           any    `json:"baselineReviewOk"`
	BaselineReviewBlockerCount any    `json:"baselineReviewBlockerCount"`
	SavedBaselinePath          any    `json:"savedBaselinePath"`
}

type Summary struct {
	Total    int            `json:"total"`
	Statuses map[string]int `json:"statuses"`
	Proof    ProofSummary   `json:"proof"`
}

type ProofSummary struct {
	RecordCount     int            `json:"recordCount"`
	Completeness    map[string]int `json:"completeness"`
	RequiredTotal   int            `json:"requiredTotal"`
	RequiredMissing int            `json:"requiredMissing"`
	RequiredFailed  int            `json:"requiredFailed"`
	ByCategory      map[string]int `json:"byCategory"`
	MissingRequired []ProofGap     `json:"missingRequired"`
	FailedRequired  []ProofGap     `json:"failedRequired"`
}

type ProofGap struct {
	Scenario    string `json:"scenario"`
	State       string `json:"state"`
	SampleIndex int    `json:"sampleIndex"`
	ID          string `json:"id"`
	Category    string `json:"category"`
	Status      string `json:"status"`
	Summary     string `json:"summary"`
}

type Record struct {
	Scenario       string             `json:"scenario"`
	Surface        string             `json:"surface"`
	Title          string             `json:"title"`
	Status         string             `json:"status"`
	Target         string             `json:"target"`
	State          map[string]string  `json:"state"`
	Repeat         RecordRepeat       `json:"repeat"`
	LikelyOwner    string             `json:"likelyOwner"`
	Cleanup        string             `json:"cleanup"`
	RetainedReason string             `json:"retainedReason"`
	Measurements   RecordMeasurements `json:"measurements"`
	EvidenceLedger Ledger             `json:"evidenceLedger"`
}

type RecordRepeat struct {
	Index int `json:"index"`
	Total int `json:"total"`
}

type RecordMeasurements struct {
	DurationMS               int64  `json:"durationMs"`
	ResourceMeasurementScope string `json:"resourceMeasurementScope"`
}

type Ledger struct {
	SchemaVersion string        `json:"schemaVersion"`
	Completeness  string        `json:"completeness"`
	Summary       LedgerSummary `json:"summary"`
	Entries       []LedgerEntry `json:"entries"`
}

type LedgerSummary struct {
	Required        int            `json:"required"`
	RequiredMissing int            `json:"requiredMissing"`
	RequiredFailed  int            `json:"requiredFailed"`
	ByStatus        map[string]int `json:"byStatus"`
	ByCategory      map[string]int `json:"byCategory"`
}

type LedgerEntry struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Required bool   `json:"required"`
	Status   string `json:"status"`
	Summary  string `json:"summary"`
}

type Evidence struct {
	SchemaVersion          string            `json:"schemaVersion"`
	KovaReportSchema       string            `json:"kovaReportSchema"`
	KovaReviewedCommit     string            `json:"kovaReviewedCommit"`
	ArtifactManifestSHA256 string            `json:"artifactManifestSha256"`
	MemberID               string            `json:"memberId"`
	Track                  string            `json:"track"`
	Cycle                  int               `json:"cycle"`
	Continuity             Continuity        `json:"continuity"`
	Phases                 []PhaseEvidence   `json:"phases"`
	Channels               []ChannelReceipt  `json:"channels"`
	Providers              []ProviderReceipt `json:"providers"`
}

type Continuity struct {
	CanaryValid          bool   `json:"canaryValid"`
	PreviousFingerprint  string `json:"previousFingerprint,omitempty"`
	BeforeFingerprint    string `json:"beforeFingerprint"`
	AfterFingerprint     string `json:"afterFingerprint"`
	MatchesPreviousAfter bool   `json:"matchesPreviousAfter"`
}

type PhaseEvidence struct {
	Phase                    string           `json:"phase"`
	LaneID                   string           `json:"laneId,omitempty"`
	Status                   string           `json:"status"`
	Contract                 string           `json:"contract"`
	DurationMS               int64            `json:"durationMs"`
	ExitCode                 int              `json:"exitCode"`
	FailureKind              string           `json:"failureKind,omitempty"`
	TimedOut                 bool             `json:"timedOut,omitempty"`
	ContractSHA256           string           `json:"contractSha256,omitempty"`
	ContractBytes            int64            `json:"contractBytes,omitempty"`
	ReferencedEvidenceSHA256 string           `json:"referencedEvidenceSha256,omitempty"`
	Stdout                   ArtifactEvidence `json:"stdout"`
	Stderr                   ArtifactEvidence `json:"stderr"`
}

type ArtifactEvidence struct {
	SHA256        string `json:"sha256"`
	StreamSHA256  string `json:"streamSha256"`
	Bytes         int64  `json:"bytes"`
	CapturedBytes int64  `json:"capturedBytes"`
	Truncated     bool   `json:"truncated"`
}

type ChannelReceipt struct {
	ID           string `json:"id"`
	Mode         string `json:"mode"`
	ProviderID   string `json:"providerId"`
	CrablineMode string `json:"crablineMode"`
	Status       string `json:"status"`
}

type ProviderReceipt struct {
	ID           string `json:"id"`
	Engine       string `json:"engine"`
	Model        string `json:"model"`
	Quantization string `json:"quantization"`
	ToolCalling  string `json:"toolCalling"`
	Status       string `json:"status"`
}

type historyEntry struct {
	SchemaVersion     string            `json:"schemaVersion"`
	Event             string            `json:"event"`
	Cycle             int               `json:"cycle"`
	BeforeFingerprint string            `json:"beforeFingerprint,omitempty"`
	AfterFingerprint  string            `json:"afterFingerprint,omitempty"`
	RunPath           string            `json:"runPath"`
	ReportSHA256      string            `json:"reportSha256,omitempty"`
	HTMLSHA256        string            `json:"htmlSha256,omitempty"`
	PreviousSHA256    string            `json:"previousSha256,omitempty"`
	RecordedAt        string            `json:"recordedAt"`
	ReportFormat      string            `json:"reportFormat,omitempty"`
	CompanionSHA256   map[string]string `json:"companionSha256,omitempty"`
}

type historyState struct {
	LastFinal historyEntry
	Pending   *historyEntry
	LastSHA   string
	Starts    []historyEntry
}

func historyCycleIntent(entry historyEntry) safety.HistoryCycleIntent {
	return safety.HistoryCycleIntent{Cycle: entry.Cycle, BeforeFingerprint: entry.BeforeFingerprint, RunPath: entry.RunPath, RecordedAt: entry.RecordedAt, ReportFormat: entry.ReportFormat}
}

func historyStartMatchesIntent(entry historyEntry, intent safety.HistoryCycleIntent) bool {
	return historyCycleIntent(entry) == intent
}

func validateHistoryCycleBindings(member config.Member, starts []historyEntry) error {
	intents, err := safety.ReadHistoryCycles(member)
	if err != nil {
		return err
	}
	if len(intents) != len(starts) {
		return errors.New("history cycle anchor set does not match evidence history")
	}
	for index, start := range starts {
		if !historyStartMatchesIntent(start, intents[index]) {
			return errors.New("history cycle anchor conflicts with evidence history")
		}
	}
	return nil
}

type artifactManifest struct {
	SchemaVersion string                   `json:"schemaVersion"`
	Degraded      bool                     `json:"degraded"`
	Tree          artifactTreeReceipt      `json:"tree"`
	Violations    artifactViolationSummary `json:"violations"`
	Entries       []artifactManifestEntry  `json:"entries"`
}

type artifactTreeReceipt struct {
	EntryCount int    `json:"entryCount"`
	TotalBytes int64  `json:"totalBytes"`
	SHA256     string `json:"sha256"`
}

type artifactViolationSummary struct {
	UnsafePermissions     int  `json:"unsafePermissions"`
	UnsupportedFiles      int  `json:"unsupportedFiles"`
	UnreadableFiles       int  `json:"unreadableFiles"`
	UnreadableDirectories int  `json:"unreadableDirectories"`
	HashFileLimit         bool `json:"hashFileLimit"`
	HashByteLimit         bool `json:"hashByteLimit"`
}

type artifactManifestEntry struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	Mode   string `json:"mode"`
	SHA256 string `json:"sha256"`
}

func BuildPlan(c *config.Config) Plan {
	plan := Plan{SchemaVersion: "fieldfleet.plan.v1", Mode: "dry-run", PhaseOrder: []string{"upgrade", "smoke", "channel", "provider", "soak"}}
	for _, member := range c.Members {
		pm := PlanMember{ID: member.ID, Track: member.Track, State: "standing", Channels: []PlanChannel{}, Providers: []PlanProvider{}}
		for _, lane := range member.Channels {
			pm.Channels = append(pm.Channels, PlanChannel{ID: lane.ID, Mode: lane.Mode, ProviderID: lane.ProviderID, CrablineMode: lane.CrablineMode})
		}
		for _, lane := range member.Providers {
			pm.Providers = append(pm.Providers, PlanProvider{ID: lane.ID, Engine: lane.Engine, Model: lane.Model, Quantization: lane.Quantization, ToolCalling: lane.ToolCalling})
		}
		plan.Members = append(plan.Members, pm)
	}
	return plan
}

func Run(c *config.Config, memberID string, execute bool, now time.Time) (*Report, string, error) {
	if runtime.GOOS != "linux" {
		return nil, "", errors.New("Field Fleet execution requires Linux process-group containment")
	}
	if c == nil {
		return nil, "", errors.New("fleet configuration is required")
	}
	if err := c.Validate(); err != nil {
		return nil, "", err
	}
	if err := safety.ValidatePaths(c); err != nil {
		return nil, "", err
	}
	member, err := c.Member(memberID)
	if err != nil {
		return nil, "", err
	}
	if !execute {
		return nil, "", errors.New("run is dry-run by default; inspect plan or pass --execute")
	}
	if err := safety.EnsureDir(c.ArtifactRoot, 0700); err != nil {
		return nil, "", err
	}
	memberLock, err := safety.AcquireMemberLock(member.StateDir)
	if err != nil {
		return nil, "", err
	}
	defer memberLock.Close()
	artifactLock, err := safety.AcquireLock(filepath.Join(c.ArtifactRoot, "locks", member.ID+".lock"))
	if err != nil {
		return nil, "", err
	}
	defer artifactLock.Close()
	enrollment, err := safety.VerifyEnrollment(*member)
	if err != nil {
		return nil, "", err
	}
	historyPath := filepath.Join(c.ArtifactRoot, "history", member.ID)
	history, err := readHistory(historyPath, c.ArtifactRoot, member.ID)
	if err != nil {
		return nil, "", err
	}
	intents, err := safety.ReadHistoryCycles(*member)
	if err != nil {
		return nil, "", err
	}
	minimumIntents := len(history.Starts)
	if history.Pending != nil {
		minimumIntents--
	}
	if len(intents) < minimumIntents || len(intents) > len(history.Starts)+1 {
		return nil, "", errors.New("history cycle anchor set does not match evidence history")
	}
	for index, start := range history.Starts[:min(len(history.Starts), len(intents))] {
		if !historyStartMatchesIntent(start, intents[index]) {
			return nil, "", errors.New("history cycle anchor conflicts with evidence history")
		}
	}
	if history.Pending != nil {
		if len(intents) != len(history.Starts) && len(intents) != len(history.Starts)-1 {
			return nil, "", errors.New("history cycle anchor set does not match pending evidence")
		}
		return recoverPendingCycle(c, *member, historyPath, history, now)
	}
	if len(intents) == len(history.Starts)+1 {
		intent := intents[len(intents)-1]
		pending := historyEntry{SchemaVersion: "fieldfleet.history.v2", Event: "pending", Cycle: intent.Cycle, BeforeFingerprint: intent.BeforeFingerprint, RunPath: intent.RunPath, RecordedAt: intent.RecordedAt, ReportFormat: intent.ReportFormat}
		pendingSHA, appendErr := appendHistory(historyPath, pending, history.LastSHA)
		if appendErr != nil {
			return nil, "", appendErr
		}
		history.Pending = &pending
		history.LastSHA = pendingSHA
		history.Starts = append(history.Starts, pending)
		return recoverPendingCycle(c, *member, historyPath, history, now)
	}
	cycle := history.LastFinal.Cycle + 1
	before, err := safety.StateFingerprint(member.StateDir)
	if err != nil {
		return nil, "", err
	}
	previousFingerprint := enrollment.BaselineFingerprint
	if history.LastFinal.Cycle > 0 {
		previousFingerprint = history.LastFinal.AfterFingerprint
	}
	continuityOK := previousFingerprint == before
	if !continuityOK {
		return nil, "", fmt.Errorf("state continuity failure: before fingerprint does not match prior cycle")
	}
	runRel := filepath.Join("runs", member.ID, fmt.Sprintf("cycle-%06d", cycle))
	runDir := filepath.Join(c.ArtifactRoot, runRel)
	pending := historyEntry{SchemaVersion: "fieldfleet.history.v2", Event: "pending", Cycle: cycle, BeforeFingerprint: before, RunPath: filepath.ToSlash(runRel), RecordedAt: now.UTC().Format(time.RFC3339Nano), ReportFormat: reportFormatV2}
	if err := safety.EnsureHistoryCycle(*member, historyCycleIntent(pending)); err != nil {
		return nil, "", err
	}
	if err := validateHistoryCycleBindings(*member, append(history.Starts, pending)); err != nil {
		return nil, "", err
	}
	pendingSHA, err := appendHistory(historyPath, pending, history.LastSHA)
	if err != nil {
		return nil, "", err
	}
	if err := safety.EnsureDir(filepath.Dir(runDir), 0700); err != nil {
		return nil, "", err
	}
	if err := os.Mkdir(runDir, 0700); err != nil {
		return nil, "", fmt.Errorf("create immutable cycle directory: %w", err)
	}

	report := newReport(*member, cycle, now, runRel, previousFingerprint, before, continuityOK)

	tasks := buildTasks(*member)
	blocked := false
	for index, task := range tasks {
		phase := PhaseEvidence{}
		if blocked {
			phase = PhaseEvidence{Phase: task.phase, LaneID: task.laneID, Status: "BLOCKED", Contract: task.command.Contract, ExitCode: -1, FailureKind: "prerequisite-failed"}
		} else {
			phase, _ = executeTask(runDir, *member, cycle, index, task)
			if phase.Status != "PASS" {
				blocked = true
			}
		}
		report.FieldFleet.Phases = append(report.FieldFleet.Phases, phase)
		report.Records = append(report.Records, recordFor(*member, task, phase))
		if task.channel != nil {
			report.FieldFleet.Channels = append(report.FieldFleet.Channels, ChannelReceipt{ID: task.channel.ID, Mode: task.channel.Mode, ProviderID: task.channel.ProviderID, CrablineMode: task.channel.CrablineMode, Status: phase.Status})
		}
		if task.provider != nil {
			report.FieldFleet.Providers = append(report.FieldFleet.Providers, ProviderReceipt{ID: task.provider.ID, Engine: task.provider.Engine, Model: task.provider.Model, Quantization: task.provider.Quantization, ToolCalling: task.provider.ToolCalling, Status: phase.Status})
		}
		if err := memberLock.VerifyPath(); err != nil {
			return nil, "", fmt.Errorf("member lock integrity failure: %w", err)
		}
		if err := artifactLock.VerifyPath(); err != nil {
			return nil, "", fmt.Errorf("artifact lock integrity failure: %w", err)
		}
	}
	if _, err := safety.VerifyEnrollment(*member); err != nil {
		report.FieldFleet.Continuity.CanaryValid = false
		integrityTask := task{phase: "state-integrity", command: config.Command{Contract: "fieldfleet.enrollment.v1"}}
		report.FieldFleet.Phases = append(report.FieldFleet.Phases, PhaseEvidence{Phase: integrityTask.phase, Status: "FAIL", Contract: integrityTask.command.Contract, ExitCode: -1, FailureKind: "state-integrity"})
		report.Records = append(report.Records, recordFor(*member, integrityTask, PhaseEvidence{Phase: integrityTask.phase, Status: "FAIL", FailureKind: "state-integrity"}))
	}
	if err := validateHistoryCycleBindings(*member, append(history.Starts, pending)); err != nil {
		return nil, "", err
	}
	after, err := safety.StateFingerprint(member.StateDir)
	if err != nil {
		return nil, "", err
	}
	report.FieldFleet.Continuity.AfterFingerprint = after
	recalculateReportSummary(report)
	reportPath, reportRaw, htmlSHA, err := writeReportArtifacts(report, runDir)
	if err != nil {
		return nil, "", err
	}
	reportHash := sha256.Sum256(reportRaw)
	companionSHA, err := reportCompanionDigests(runDir)
	if err != nil {
		return nil, "", err
	}
	entry := historyEntry{SchemaVersion: "fieldfleet.history.v2", Event: "final", Cycle: cycle, BeforeFingerprint: before, AfterFingerprint: after, RunPath: filepath.ToSlash(runRel), ReportSHA256: hex.EncodeToString(reportHash[:]), HTMLSHA256: htmlSHA, RecordedAt: now.UTC().Format(time.RFC3339Nano), ReportFormat: pending.ReportFormat, CompanionSHA256: companionSHA}
	if _, err := appendHistory(historyPath, entry, pendingSHA); err != nil {
		return nil, "", err
	}
	if report.Summary.Statuses["PASS"] != report.Summary.Total {
		return report, reportPath, errors.New("one or more fleet phases failed")
	}
	return report, reportPath, nil
}

type task struct {
	phase    string
	laneID   string
	command  config.Command
	channel  *config.ChannelLane
	provider *config.ProviderLane
}

func buildTasks(member config.Member) []task {
	tasks := []task{{phase: "upgrade", command: member.Upgrade}, {phase: "smoke", command: member.Smoke}}
	for i := range member.Channels {
		lane := member.Channels[i]
		tasks = append(tasks, task{phase: "channel", laneID: lane.ID, command: lane.Command, channel: &lane})
	}
	for i := range member.Providers {
		lane := member.Providers[i]
		tasks = append(tasks, task{phase: "provider", laneID: lane.ID, command: lane.Command, provider: &lane})
	}
	return append(tasks, task{phase: "soak", command: member.Soak})
}

func executeTask(runDir string, member config.Member, cycle, index int, task task) (PhaseEvidence, contracts.Result) {
	name := fmt.Sprintf("%02d-%s", index+1, task.phase)
	if task.laneID != "" {
		name += "-" + task.laneID
	}
	dir := filepath.Join(runDir, name)
	phase := PhaseEvidence{Phase: task.phase, LaneID: task.laneID, Status: "BLOCKED", Contract: task.command.Contract, ExitCode: -1}
	if err := safety.EnsureDir(dir, 0700); err != nil {
		return failPhaseAs(phase, "BLOCKED", "artifact-directory", err, ""), contracts.Result{}
	}
	tmpDir := filepath.Join(dir, "tmp")
	if err := safety.EnsureDir(tmpDir, 0700); err != nil {
		return failPhaseAs(phase, "BLOCKED", "temporary-directory", err, dir), contracts.Result{}
	}
	contractPath := filepath.Join(dir, "contract.json")
	values := map[string]string{
		"stateDir": member.StateDir, "artifactDir": dir, "contractPath": contractPath,
		"memberId": member.ID, "track": member.Track, "cycle": strconv.Itoa(cycle), "laneId": task.laneID,
	}
	if task.channel != nil {
		values["channelMode"] = task.channel.Mode
	}
	if task.provider != nil {
		values["engine"] = task.provider.Engine
		values["model"] = task.provider.Model
		values["quantization"] = task.provider.Quantization
		values["toolCalling"] = task.provider.ToolCalling
	}
	argv, err := expandArgv(task.command.Argv, values)
	if err != nil || len(argv) == 0 || !filepath.IsAbs(argv[0]) {
		if err == nil {
			err = errors.New("expanded command is empty or not absolute")
		}
		return failPhaseAs(phase, "BLOCKED", "argv", err, dir), contracts.Result{}
	}
	stdout, err := newBoundedArtifact(filepath.Join(dir, "stdout.bin"), maxCapturedBytes)
	if err != nil {
		return failPhaseAs(phase, "BLOCKED", "stdout-artifact", err, dir), contracts.Result{}
	}
	stderr, err := newBoundedArtifact(filepath.Join(dir, "stderr.bin"), maxCapturedBytes)
	if err != nil {
		return failPhaseAs(phase, "BLOCKED", "stderr-artifact", errors.Join(err, stdout.Close()), dir), contracts.Result{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(task.command.TimeoutSeconds)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	configureProcessGroup(cmd)
	cmd.Cancel = func() error { return killProcessTree(cmd) }
	cmd.WaitDelay = 5 * time.Second
	cmd.Dir = member.StateDir
	cmd.Env = []string{"HOME=" + member.StateDir, "OPENCLAW_HOME=" + member.StateDir, "TMPDIR=" + tmpDir, "LANG=C", "LC_ALL=C", "FIELD_FLEET_MEMBER=" + member.ID, "FIELD_FLEET_TRACK=" + member.Track}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	started := time.Now()
	runErr := cmd.Run()
	backgroundProcesses, containmentErr := cleanProcessGroup(cmd)
	phase.DurationMS = time.Since(started).Milliseconds()
	phase.Stdout = stdout.Evidence()
	phase.Stderr = stderr.Evidence()
	artifactSyncErr := errors.Join(stdout.Close(), stderr.Close())
	if cmd.ProcessState != nil {
		phase.ExitCode = cmd.ProcessState.ExitCode()
	}
	if artifactSyncErr != nil {
		return failPhaseAs(phase, "INCOMPLETE", "artifact-sync", artifactSyncErr, dir), contracts.Result{}
	}
	if containmentErr != nil {
		return failPhase(phase, "process-containment", containmentErr, dir), contracts.Result{}
	}
	if backgroundProcesses {
		return failPhase(phase, "background-process", errors.New("adapter left processes in its execution group"), dir), contracts.Result{}
	}
	if runErr != nil {
		kind := "process"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			kind = "timeout"
			phase.TimedOut = true
		}
		return failPhase(phase, kind, runErr, dir), contracts.Result{}
	}
	result, err := contracts.ValidateFile(task.command.Contract, contractPath)
	if err != nil {
		return failPhaseAs(phase, "INCOMPLETE", "contract", err, dir), contracts.Result{}
	}
	phase.ContractSHA256 = result.SHA256
	phase.ContractBytes = result.Bytes
	phase.ReferencedEvidenceSHA256 = result.ReferencedSHA256
	if (task.command.Contract == "kova.report.v1" || task.command.Contract == "kova.run.receipt.v1") && (result.Mode != "execution" || result.Target != "runtime:"+member.Track) {
		return failPhase(phase, "contract-binding", errors.New("Kova receipt is not bound to the member track and execution mode"), dir), contracts.Result{}
	}
	if task.channel != nil && !result.MatchesCrabline(task.channel.ID, task.channel.ProviderID, task.channel.CrablineMode, task.channel.Mode) {
		return failPhase(phase, "contract-binding", errors.New("Crabline receipt is not bound to the configured lane"), dir), contracts.Result{}
	}
	if task.provider != nil && (result.Engine != task.provider.Engine || result.Model != task.provider.Model || result.Quantization != task.provider.Quantization || result.ToolCalling != task.provider.ToolCalling) {
		return failPhase(phase, "contract-binding", errors.New("provider receipt is not bound to the configured lane"), dir), contracts.Result{}
	}
	phase.Status = result.Status
	if phase.Status != "PASS" {
		phase = failPhaseAs(phase, phase.Status, "contract-reported-"+strings.ToLower(phase.Status), errors.New("adapter contract reported a non-passing result"), dir)
	}
	return phase, result
}

func failPhase(phase PhaseEvidence, kind string, cause error, dir string) PhaseEvidence {
	return failPhaseAs(phase, "FAIL", kind, cause, dir)
}

func failPhaseAs(phase PhaseEvidence, status, kind string, cause error, dir string) PhaseEvidence {
	phase.Status = status
	phase.FailureKind = kind
	if dir == "" || cause == nil {
		return phase
	}
	raw, err := json.MarshalIndent(map[string]any{
		"schemaVersion": "fieldfleet.privateDiagnostic.v1",
		"failureKind":   kind,
		"message":       cause.Error(),
	}, "", "  ")
	if err == nil {
		_ = writeExclusive(filepath.Join(dir, "orchestrator.json"), append(raw, '\n'), 0600)
	}
	return phase
}

func containsString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func expandArgv(argv []string, values map[string]string) ([]string, error) {
	result := make([]string, len(argv))
	for i, arg := range argv {
		expanded, err := expandArgument(arg, values)
		if err != nil {
			return nil, fmt.Errorf("argv[%d]: %w", i, err)
		}
		result[i] = expanded
	}
	return result, nil
}

func expandArgument(value string, values map[string]string) (string, error) {
	var result strings.Builder
	for index := 0; index < len(value); {
		switch value[index] {
		case '{':
			end := strings.IndexByte(value[index+1:], '}')
			if end < 0 {
				return "", errors.New("unterminated placeholder")
			}
			end += index + 1
			name := value[index+1 : end]
			if !validPlaceholderName(name) {
				return "", errors.New("malformed placeholder")
			}
			replacement, ok := values[name]
			if !ok {
				return "", fmt.Errorf("unknown placeholder %q", name)
			}
			result.WriteString(replacement)
			index = end + 1
		case '}':
			return "", errors.New("unmatched closing brace")
		default:
			result.WriteByte(value[index])
			index++
		}
	}
	if strings.ContainsRune(result.String(), 0) {
		return "", errors.New("NUL argument")
	}
	return result.String(), nil
}

func validPlaceholderName(name string) bool {
	if name == "" || !isASCIILetter(name[0]) {
		return false
	}
	for index := 1; index < len(name); index++ {
		if !isASCIILetter(name[index]) && (name[index] < '0' || name[index] > '9') {
			return false
		}
	}
	return true
}

func isASCIILetter(value byte) bool {
	return value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z'
}

type boundedArtifact struct {
	file         *os.File
	streamHash   hash.Hash
	retainedHash hash.Hash
	limit        int64
	bytes        int64
	captured     int64
}

func newBoundedArtifact(path string, limit int64) (*boundedArtifact, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	return &boundedArtifact{file: f, streamHash: sha256.New(), retainedHash: sha256.New(), limit: limit}, nil
}

func (b *boundedArtifact) Write(p []byte) (int, error) {
	b.bytes += int64(len(p))
	_, _ = b.streamHash.Write(p)
	remaining := b.limit - b.captured
	if remaining > 0 {
		chunk := p
		if int64(len(chunk)) > remaining {
			chunk = chunk[:remaining]
		}
		n, err := b.file.Write(chunk)
		_, _ = b.retainedHash.Write(chunk[:n])
		b.captured += int64(n)
		if err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (b *boundedArtifact) Close() error {
	syncErr := b.file.Sync()
	closeErr := b.file.Close()
	return errors.Join(syncErr, closeErr)
}
func (b *boundedArtifact) Evidence() ArtifactEvidence {
	return ArtifactEvidence{SHA256: hex.EncodeToString(b.retainedHash.Sum(nil)), StreamSHA256: hex.EncodeToString(b.streamHash.Sum(nil)), Bytes: b.bytes, CapturedBytes: b.captured, Truncated: b.bytes > b.captured}
}

func recordFor(member config.Member, task task, phase PhaseEvidence) Record {
	id := task.phase
	if task.laneID != "" {
		id += "-" + task.laneID
	}
	status := phase.Status
	category := evidenceCategory(phase)
	ledgerStatus := "missing"
	completeness := "incomplete"
	requiredMissing := 1
	requiredFailed := 0
	if phase.ContractSHA256 != "" || status == "PASS" {
		ledgerStatus = "passed"
		completeness = "complete"
		requiredMissing = 0
	} else if status == "FAIL" {
		ledgerStatus = "failed"
		completeness = "complete"
		requiredMissing = 0
		requiredFailed = 1
	} else if status == "INCOMPLETE" && (phase.FailureKind == "artifact-policy" || phase.FailureKind == "artifact-sync") {
		ledgerStatus = "failed"
		requiredMissing = 0
		requiredFailed = 1
	} else if status == "SKIPPED" || status == "DRY-RUN" {
		ledgerStatus = "skipped"
		completeness = "not-evaluated"
		requiredMissing = 0
	}
	if phase.ContractSHA256 != "" {
		category = "artifact"
	}
	entries := []LedgerEntry{{ID: id + "-receipt", Category: category, Required: true, Status: ledgerStatus, Summary: "bounded private evidence and contract validation captured"}}
	byStatus := map[string]int{ledgerStatus: 1}
	byCategory := map[string]int{category: 1}
	required := 1
	if phase.FailureKind == "contract-binding" {
		entries = append(entries, LedgerEntry{ID: id + "-contract-binding", Category: "invariant", Required: true, Status: "failed", Summary: "validated contract must match the configured member and lane"})
		byStatus["failed"]++
		byCategory["invariant"]++
		required++
		requiredFailed++
	}
	return Record{
		Scenario: "field-fleet-" + id, Surface: "field-fleet-" + task.phase, Title: "Field Fleet " + id,
		Status: status, Target: "runtime:" + member.Track,
		State:  map[string]string{"id": member.ID, "title": "Standing OpenClaw canary"},
		Repeat: RecordRepeat{Index: 1, Total: 1}, LikelyOwner: "Field Fleet",
		Cleanup: "retained", RetainedReason: "field-fleet-standing-member",
		Measurements: RecordMeasurements{DurationMS: phase.DurationMS, ResourceMeasurementScope: "harness"},
		EvidenceLedger: Ledger{
			SchemaVersion: "kova.evidenceLedger.v1", Completeness: completeness,
			Summary: LedgerSummary{Required: required, RequiredMissing: requiredMissing, RequiredFailed: requiredFailed, ByStatus: byStatus, ByCategory: byCategory},
			Entries: entries,
		},
	}
}

func evidenceCategory(phase PhaseEvidence) string {
	switch phase.FailureKind {
	case "artifact-policy", "artifact-sync", "contract":
		return "artifact"
	case "process-containment", "background-process", "state-integrity":
		return "invariant"
	default:
		return "command"
	}
}

func newReport(member config.Member, cycle int, now time.Time, runRel, previousFingerprint, beforeFingerprint string, continuityOK bool) *Report {
	networkFrontage := NetworkFrontage{SchemaVersion: "kova.networkFrontage.v1", Mode: "port", Enabled: false, Allocations: []any{}}
	return &Report{
		SchemaVersion: ReportSchema,
		GeneratedAt:   now.UTC().Format(time.RFC3339Nano),
		RunID:         fmt.Sprintf("field-fleet-%s-%06d", member.ID, cycle),
		OutputPaths: map[string]string{
			"markdown": filepath.ToSlash(filepath.Join(runRel, "report.md")),
			"json":     filepath.ToSlash(filepath.Join(runRel, "report.json")),
			"summary":  filepath.ToSlash(filepath.Join(runRel, "report.summary.json")),
			"html":     filepath.ToSlash(filepath.Join(runRel, "report.html")),
		},
		Mode: "execution", Profile: nil, Target: "runtime:" + member.Track, From: nil,
		Controls: ReportControls{Repeat: 1, Parallel: 1, Auth: "skip", NetworkFrontage: networkFrontage},
		Auth: AuthReport{
			SchemaVersion: "kova.auth.report.v1", RequestedMode: "skip", ModelID: nil,
			CredentialStore: CredentialSummary{SchemaVersion: "kova.credentials.summary.v1", Home: nil},
			Live:            LiveAuthSummary{Available: false, ProviderID: nil, Method: "skip", ExternalCLI: nil, Verification: nil, EnvVars: []string{}, Reason: "Field Fleet delegates authentication to phase adapters", EnvironmentDependent: false},
		},
		State:    ReportState{ID: member.ID, Title: "Standing OpenClaw canary", Objective: "Preserve and exercise accumulated member state across daily upgrades."},
		Platform: ReportPlatform{OS: runtime.GOOS, Arch: kovaArchitecture(), Release: platformRelease(), Node: nil}, TargetCleanup: nil,
		NetworkFrontage: networkFrontage,
		Performance:     Performance{SchemaVersion: "kova.performance.v1", Repeat: 1, Parallel: nil, ParallelContaminated: false, ProfiledRunCount: 0},
		Baseline:        nil, Gate: nil,
		Summary: Summary{Statuses: map[string]int{}, Proof: emptyProofSummary()},
		Records: []Record{},
		FieldFleet: Evidence{
			SchemaVersion: ExtensionSchema, KovaReportSchema: ReportSchema, KovaReviewedCommit: KovaReviewedCommit, MemberID: member.ID, Track: member.Track, Cycle: cycle,
			Continuity: Continuity{CanaryValid: true, PreviousFingerprint: previousFingerprint, BeforeFingerprint: beforeFingerprint, MatchesPreviousAfter: continuityOK},
			Phases:     []PhaseEvidence{}, Channels: []ChannelReceipt{}, Providers: []ProviderReceipt{},
		},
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

func writeReportArtifacts(report *Report, runDir string) (string, []byte, string, error) {
	manifestSHA, degraded, err := writeArtifactManifest(runDir)
	if err != nil {
		return "", nil, "", err
	}
	report.FieldFleet.ArtifactManifestSHA256 = manifestSHA
	if degraded {
		artifactTask := task{phase: "artifact-integrity", command: config.Command{Contract: "fieldfleet.artifactManifest.v1"}}
		report.FieldFleet.Phases = append(report.FieldFleet.Phases, PhaseEvidence{Phase: artifactTask.phase, Status: "INCOMPLETE", Contract: artifactTask.command.Contract, ExitCode: -1, FailureKind: "artifact-policy"})
		member := config.Member{ID: report.FieldFleet.MemberID, Track: report.FieldFleet.Track}
		report.Records = append(report.Records, recordFor(member, artifactTask, PhaseEvidence{Phase: artifactTask.phase, Status: "INCOMPLETE", FailureKind: "artifact-policy"}))
		recalculateReportSummary(report)
	}
	reportPath := filepath.Join(runDir, "report.json")
	reportRaw, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", nil, "", err
	}
	reportRaw = append(reportRaw, '\n')
	if err := writeExclusive(reportPath, reportRaw, 0600); err != nil {
		return "", nil, "", err
	}
	htmlRaw, err := writeOrVerifyReportCompanions(report, runDir)
	if err != nil {
		return "", nil, "", err
	}
	htmlDigest := sha256.Sum256(htmlRaw)
	return reportPath, reportRaw, hex.EncodeToString(htmlDigest[:]), nil
}

type kovaArtifactIndex struct {
	SchemaVersion string                   `json:"schemaVersion"`
	GeneratedAt   string                   `json:"generatedAt"`
	BundleRoot    string                   `json:"bundleRoot"`
	Complete      bool                     `json:"complete"`
	FileCount     int                      `json:"fileCount"`
	TotalBytes    int64                    `json:"totalBytes"`
	Entries       []kovaArtifactIndexEntry `json:"entries"`
}

type kovaArtifactIndexEntry struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

func writeOrVerifyReportCompanions(report *Report, runDir string) ([]byte, error) {
	htmlRaw, err := renderReportHTML(report)
	if err != nil {
		return nil, err
	}
	if err := writeOrVerifyCanonical(filepath.Join(runDir, "report.html"), htmlRaw, "HTML"); err != nil {
		return nil, err
	}
	markdownRaw := renderReportMarkdown(report)
	if err := writeOrVerifyCanonical(filepath.Join(runDir, "report.md"), markdownRaw, "Markdown"); err != nil {
		return nil, err
	}
	summaryRaw, err := renderCompactSummary(report)
	if err != nil {
		return nil, err
	}
	if err := writeOrVerifyCanonical(filepath.Join(runDir, "report.summary.json"), summaryRaw, "summary JSON"); err != nil {
		return nil, err
	}
	indexRaw, err := buildKovaArtifactIndex(runDir, report)
	if err != nil {
		return nil, err
	}
	if err := writeOrVerifyCanonical(filepath.Join(runDir, "artifact-index.json"), indexRaw, "artifact index"); err != nil {
		return nil, err
	}
	return htmlRaw, nil
}

func verifyReportCompanions(report *Report, runDir string) ([]byte, error) {
	htmlRaw, err := renderReportHTML(report)
	if err != nil {
		return nil, err
	}
	if err := verifyCanonical(filepath.Join(runDir, "report.html"), htmlRaw, "HTML"); err != nil {
		return nil, err
	}
	if err := verifyCanonical(filepath.Join(runDir, "report.md"), renderReportMarkdown(report), "Markdown"); err != nil {
		return nil, err
	}
	summaryRaw, err := renderCompactSummary(report)
	if err != nil {
		return nil, err
	}
	if err := verifyCanonical(filepath.Join(runDir, "report.summary.json"), summaryRaw, "summary JSON"); err != nil {
		return nil, err
	}
	indexRaw, err := buildKovaArtifactIndex(runDir, report)
	if err != nil {
		return nil, err
	}
	if err := verifyCanonical(filepath.Join(runDir, "artifact-index.json"), indexRaw, "artifact index"); err != nil {
		return nil, err
	}
	return htmlRaw, nil
}

func reportCompanionDigests(runDir string) (map[string]string, error) {
	digests := map[string]string{}
	for _, name := range []string{"report.html", "report.md", "report.summary.json", "artifact-index.json"} {
		raw, err := readPrivateRegular(filepath.Join(runDir, name), maxReportBytes)
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(raw)
		digests[name] = hex.EncodeToString(digest[:])
	}
	return digests, nil
}

func verifyReportCompanionDigests(runDir string, expected map[string]string) error {
	actual, err := reportCompanionDigests(runDir)
	if err != nil {
		return err
	}
	if len(expected) != len(actual) {
		return errors.New("historical report companion digest set is incomplete")
	}
	for name, digest := range actual {
		if !hexDigest(expected[name]) || expected[name] != digest {
			return fmt.Errorf("historical report companion %q digest mismatch", name)
		}
	}
	return nil
}

func writeOrVerifyCanonical(path string, expected []byte, label string) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return writeExclusive(path, expected, 0600)
	} else if err != nil {
		return err
	}
	actual, err := readPrivateRegular(path, maxReportBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(actual, expected) {
		return fmt.Errorf("pending cycle %s does not match its validated report", label)
	}
	return nil
}

func verifyCanonical(path string, expected []byte, label string) error {
	actual, err := readPrivateRegular(path, maxReportBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(actual, expected) {
		return fmt.Errorf("finalized cycle %s does not match its authenticated report", label)
	}
	return nil
}

func renderReportMarkdown(report *Report) []byte {
	var out strings.Builder
	out.WriteString("# Field Fleet Kova Report\n\n")
	fmt.Fprintf(&out, "- Run: `%s`\n", report.RunID)
	fmt.Fprintf(&out, "- Target: `%s`\n", report.Target)
	fmt.Fprintf(&out, "- Standing member: `%s` (`%s`)\n", report.FieldFleet.MemberID, report.FieldFleet.Track)
	fmt.Fprintf(&out, "- Cycle: %d\n", report.FieldFleet.Cycle)
	out.WriteString("- Statuses:")
	for _, status := range []string{"PASS", "FAIL", "INCOMPLETE", "BLOCKED", "SKIPPED", "DRY-RUN"} {
		if count := report.Summary.Statuses[status]; count > 0 {
			fmt.Fprintf(&out, " %s=%d", status, count)
		}
	}
	out.WriteString("\n")
	fmt.Fprintf(&out, "- Proof: required=%d missing=%d failed=%d\n\n", report.Summary.Proof.RequiredTotal, report.Summary.Proof.RequiredMissing, report.Summary.Proof.RequiredFailed)
	out.WriteString("| Scenario | Status | Cleanup |\n|---|---:|---|\n")
	for _, record := range report.Records {
		fmt.Fprintf(&out, "| %s | %s | %s |\n", record.Scenario, record.Status, record.Cleanup)
	}
	return []byte(out.String())
}

func renderCompactSummary(report *Report) ([]byte, error) {
	findings := compactFindings(report)
	samples := compactSamples(report)
	decision := compactDecision(report, len(findings))
	summary := map[string]any{
		"schemaVersion":     "kova.report.summary.v1",
		"generatedAt":       report.GeneratedAt,
		"runId":             report.RunID,
		"reportGeneratedAt": report.GeneratedAt,
		"mode":              report.Mode,
		"target":            report.Target,
		"from":              report.From,
		"platform":          report.Platform,
		"decision":          decision,
		"run": map[string]any{
			"profile": report.Profile, "state": report.State, "repeat": report.Controls.Repeat,
			"parallel": report.Controls.Parallel, "auth": report.Auth,
			"targetCleanup": report.TargetCleanup, "networkFrontage": report.NetworkFrontage,
		},
		"coverage": compactCoverage(report),
		"proof":    report.Summary.Proof,
		"channelCapabilities": map[string]any{
			"total": 0, "required": 0, "passed": 0, "failed": 0, "missing": 0, "skipped": 0,
			"byStatus": map[string]int{}, "byChannel": []any{}, "failedRequired": []any{}, "missingRequired": []any{},
		},
		"gate":                    report.Gate,
		"performance":             compactPerformance(report),
		"failureBrief":            compactFailureBrief(report, decision),
		"recommendedNextScenario": nil,
		"statuses":                report.Summary.Statuses,
		"findings":                findings,
		"groups":                  compactGroups(report),
		"samples":                 samples,
		"artifacts":               compactArtifacts(report),
		"scenarios":               samples,
		"fieldFleet":              map[string]any{"memberId": report.FieldFleet.MemberID, "track": report.FieldFleet.Track, "cycle": report.FieldFleet.Cycle},
	}
	raw, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func compactDecision(report *Report, findingCount int) map[string]any {
	verdict := "PASS"
	reason := "all executed scenarios passed"
	ok := true
	for _, candidate := range []struct{ status, reason string }{
		{"BLOCKED", "one or more scenarios were blocked"},
		{"INCOMPLETE", "one or more scenarios were missing required proof"},
		{"FAIL", "one or more scenarios failed"},
		{"DRY-RUN", "one or more scenarios were planned but not executed"},
		{"SKIPPED", "one or more scenarios were skipped"},
	} {
		if report.Summary.Statuses[candidate.status] > 0 {
			verdict, reason, ok = candidate.status, candidate.reason, false
			break
		}
	}
	return map[string]any{"verdict": verdict, "ok": ok, "reason": reason, "blockingFindingCount": findingCount, "warningFindingCount": 0}
}

func compactCoverage(report *Report) map[string]any {
	scenarios, states, surfaces := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, record := range report.Records {
		scenarios[record.Scenario] = true
		states[record.State["id"]] = true
		surfaces[record.Surface] = true
	}
	return map[string]any{
		"recordCount": len(report.Records), "scenarioCount": len(scenarios), "scenarios": sortedKeys(scenarios),
		"stateCount": len(states), "states": sortedKeys(states), "surfaceCount": len(surfaces), "surfaces": sortedKeys(surfaces),
	}
}

func sortedKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for value := range values {
		if value != "" {
			keys = append(keys, value)
		}
	}
	sort.Strings(keys)
	return keys
}

func compactFindings(report *Report) []map[string]any {
	findings := []map[string]any{}
	covered := map[string]bool{}
	for _, gap := range append(append([]ProofGap{}, report.Summary.Proof.MissingRequired...), report.Summary.Proof.FailedRequired...) {
		severity := "incomplete"
		if gap.Status == "failed" && gap.Category != "artifact" {
			severity = "fail"
		}
		findings = append(findings, map[string]any{
			"id": gap.Scenario + ":" + gap.State + ":" + gap.ID, "severity": severity, "kind": "evidence",
			"scenario": gap.Scenario, "state": gap.State, "sampleIndex": gap.SampleIndex,
			"ownerArea": "Field Fleet", "metric": nil, "summary": gap.Summary,
			"expected": "required proof obligation passes", "actual": gap.Status, "evidence": []any{},
		})
		covered[gap.Scenario+"\x00"+gap.State] = true
	}
	for index, record := range report.Records {
		if record.Status == "PASS" || covered[record.Scenario+"\x00"+record.State["id"]] {
			continue
		}
		severity := "incomplete"
		if record.Status == "FAIL" {
			severity = "fail"
		}
		failureKind := "adapter-reported-" + strings.ToLower(record.Status)
		if index < len(report.FieldFleet.Phases) && report.FieldFleet.Phases[index].FailureKind != "" {
			failureKind = report.FieldFleet.Phases[index].FailureKind
		}
		findings = append(findings, map[string]any{
			"id": record.Scenario + ":" + record.State["id"] + ":status", "severity": severity, "kind": "adapter",
			"scenario": record.Scenario, "state": record.State["id"], "sampleIndex": record.Repeat.Index,
			"ownerArea": record.LikelyOwner, "metric": nil, "summary": "scenario status " + record.Status + ": " + failureKind,
			"expected": "scenario passes", "actual": record.Status, "evidence": []string{failureKind},
		})
	}
	return findings
}

func compactFailureBrief(report *Report, decision map[string]any) any {
	for index, record := range report.Records {
		if record.Status != "FAIL" && record.Status != "INCOMPLETE" && record.Status != "BLOCKED" {
			continue
		}
		why := "scenario reported " + record.Status
		evidence := []string{}
		if index < len(report.FieldFleet.Phases) && report.FieldFleet.Phases[index].FailureKind != "" {
			why += ": " + report.FieldFleet.Phases[index].FailureKind
			evidence = append(evidence, report.FieldFleet.Phases[index].FailureKind)
		}
		primary := record.Scenario + "/" + record.State["id"]
		return map[string]any{
			"decision": decision["verdict"], "primaryBlocker": primary, "why": why, "evidence": evidence,
			"likelyOwner": record.LikelyOwner, "fixerPrompt": "Investigate " + primary + " using its bounded private Field Fleet evidence.",
		}
	}
	return nil
}

func compactGroups(report *Report) []map[string]any {
	groups := map[string]map[string]any{}
	for _, record := range report.Records {
		state := record.State["id"]
		key := strings.Join([]string{record.Scenario, record.Surface, state}, "|")
		group, ok := groups[key]
		if !ok {
			group = map[string]any{
				"key": key, "scenario": record.Scenario, "surface": record.Surface, "state": state,
				"title": record.Title, "sampleCount": 0, "statuses": map[string]int{},
				"resourceInterpretation": nil, "resourceMeasurementScope": record.Measurements.ResourceMeasurementScope,
				"resourceHeadlineContract": nil, "metrics": map[string]any{},
			}
			groups[key] = group
		}
		group["sampleCount"] = group["sampleCount"].(int) + 1
		statuses := group["statuses"].(map[string]int)
		statuses[record.Status]++
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	result := make([]map[string]any, 0, len(keys))
	for _, key := range keys {
		result = append(result, groups[key])
	}
	return result
}

func compactSamples(report *Report) []map[string]any {
	samples := make([]map[string]any, 0, len(report.Records))
	for _, record := range report.Records {
		samples = append(samples, map[string]any{
			"scenario": record.Scenario, "surface": record.Surface, "title": record.Title,
			"status": record.Status, "target": record.Target, "state": record.State,
			"sampleIndex": record.Repeat.Index, "repeatTotal": record.Repeat.Total,
			"cleanup": record.Cleanup, "retainedReason": record.RetainedReason,
			"failureReason": nil, "failedCommand": nil, "violations": []any{}, "measurements": compactMeasurements(record.Measurements),
		})
	}
	return samples
}

func compactMeasurements(measurements RecordMeasurements) map[string]any {
	return map[string]any{
		"readiness": map[string]any{"listeningReadyAtMs": nil, "healthReadyAtMs": nil, "classification": nil, "reason": nil},
		"health":    map[string]any{"startupP95Ms": nil, "postReadyP95Ms": nil, "finalFailures": nil, "totalFailures": nil, "slowestSample": nil},
		"resources": map[string]any{
			"peakRssMb": nil, "cpuPercentMax": nil, "resourceMeasurementScope": measurements.ResourceMeasurementScope,
			"resourceHeadlineContract": nil, "measurementScopeSummary": nil, "primaryRole": nil, "gateKind": nil,
			"sampleCount": 0, "commandTreePeakRssMb": nil, "gatewayPeakRssMb": nil, "trackedPeakRssMb": nil,
			"topRolesByRss": []any{}, "topRolesByCpu": []any{},
		},
		"agent":       map[string]any{"turnMs": nil, "turns": []any{}},
		"attribution": map[string]any{"gatewaySession": nil, "agentCli": nil},
		"plugins":     map[string]any{"missingDependencyErrors": nil, "pluginLoadFailures": nil},
		"diagnostics": map[string]any{"timelineAvailable": nil, "timelineEventCount": nil, "openSpans": []any{}},
		"fieldFleet":  map[string]any{"durationMs": measurements.DurationMS},
	}
}

func compactArtifacts(report *Report) []map[string]any {
	return []map[string]any{
		{"kind": "markdown-report", "path": report.OutputPaths["markdown"]},
		{"kind": "json-report", "path": report.OutputPaths["json"]},
		{"kind": "summary-json", "path": report.OutputPaths["summary"]},
	}
}

func compactPerformance(report *Report) map[string]any {
	return map[string]any{
		"schemaVersion": report.Performance.SchemaVersion, "resourceMeasurementScope": nil, "resourceHeadlineContract": nil,
		"repeat": report.Performance.Repeat, "groupCount": report.Performance.GroupCount,
		"unstableGroupCount": report.Performance.UnstableGroupCount, "profiledRunCount": report.Performance.ProfiledRunCount,
		"baselineRegressionCount": nil, "missingBaselineCount": nil, "resourceContractMismatchCount": nil,
		"skippedMetricCount": nil, "resourceContractMismatches": []any{}, "baselineReviewOk": nil,
		"baselineReviewBlockerCount": nil, "savedBaselinePath": nil, "regressions": []any{},
	}
}

func buildKovaArtifactIndex(runDir string, report *Report) ([]byte, error) {
	manifestRaw, err := readPrivateRegular(filepath.Join(runDir, "artifact-manifest.json"), maxReportBytes)
	if err != nil {
		return nil, err
	}
	var manifest artifactManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil || manifest.SchemaVersion != "fieldfleet.artifactManifest.v1" || len(manifest.Entries) > maxManifestFiles {
		return nil, errors.New("cannot build Kova index from invalid Field Fleet manifest")
	}
	index := kovaArtifactIndex{SchemaVersion: "kova.artifact.index.v1", GeneratedAt: report.GeneratedAt, BundleRoot: report.RunID, Complete: !manifest.Degraded, Entries: []kovaArtifactIndexEntry{}}
	rootFiles := []string{"artifact-manifest.json", "report.json", "report.html", "report.md", "report.summary.json"}
	for _, rel := range rootFiles {
		entry, err := indexRegularFile(runDir, rel, maxReportBytes)
		if err != nil {
			return nil, err
		}
		index.Entries = append(index.Entries, entry)
	}
	for _, entry := range manifest.Entries {
		if filepath.IsAbs(entry.Path) || entry.Path == "" || entry.Path == "." || entry.Path == ".." || strings.HasPrefix(entry.Path, "../") || entry.Bytes < 0 || entry.Bytes > maxManifestBytes || !hexDigest(entry.SHA256) {
			return nil, errors.New("Field Fleet manifest contains an invalid portable-index entry")
		}
		actual, err := indexRegularFile(runDir, entry.Path, maxManifestBytes)
		if err != nil || actual.Bytes != entry.Bytes || actual.SHA256 != entry.SHA256 {
			return nil, errors.New("Field Fleet manifest entry changed before Kova indexing")
		}
		index.Entries = append(index.Entries, actual)
	}
	for _, entry := range index.Entries {
		if index.TotalBytes > math.MaxInt64-entry.Bytes || index.TotalBytes > maxManifestBytes+5*maxReportBytes-entry.Bytes {
			return nil, errors.New("artifact index byte count exceeds its envelope")
		}
		index.TotalBytes += entry.Bytes
	}
	sort.Slice(index.Entries, func(i, j int) bool { return index.Entries[i].Path < index.Entries[j].Path })
	index.FileCount = len(index.Entries)
	raw, err := json.MarshalIndent(index, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func indexRegularFile(runDir, rel string, maxBytes int64) (kovaArtifactIndexEntry, error) {
	path := filepath.Join(runDir, filepath.FromSlash(rel))
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 || info.Size() < 0 || info.Size() > maxBytes {
		return kovaArtifactIndexEntry{}, fmt.Errorf("portable index artifact %q is unsafe or out of bounds", rel)
	}
	digest, err := hashRegularArtifact(path)
	if err != nil {
		return kovaArtifactIndexEntry{}, err
	}
	return kovaArtifactIndexEntry{Path: filepath.ToSlash(rel), Bytes: info.Size(), SHA256: digest}, nil
}

func recalculateReportSummary(report *Report) {
	report.Summary = Summary{Total: len(report.Records), Statuses: map[string]int{}, Proof: emptyProofSummary()}
	report.Summary.Proof.RecordCount = len(report.Records)
	for _, record := range report.Records {
		report.Summary.Statuses[record.Status]++
		report.Summary.Proof.Completeness[record.EvidenceLedger.Completeness]++
		report.Summary.Proof.RequiredTotal += record.EvidenceLedger.Summary.Required
		report.Summary.Proof.RequiredMissing += record.EvidenceLedger.Summary.RequiredMissing
		report.Summary.Proof.RequiredFailed += record.EvidenceLedger.Summary.RequiredFailed
		for category, count := range record.EvidenceLedger.Summary.ByCategory {
			report.Summary.Proof.ByCategory[category] += count
		}
		for _, entry := range record.EvidenceLedger.Entries {
			if !entry.Required || entry.Status != "missing" && entry.Status != "failed" {
				continue
			}
			gap := ProofGap{Scenario: record.Scenario, State: record.State["id"], SampleIndex: record.Repeat.Index, ID: entry.ID, Category: entry.Category, Status: entry.Status, Summary: entry.Summary}
			if entry.Status == "missing" {
				report.Summary.Proof.MissingRequired = append(report.Summary.Proof.MissingRequired, gap)
			} else {
				report.Summary.Proof.FailedRequired = append(report.Summary.Proof.FailedRequired, gap)
			}
		}
	}
	report.Performance.GroupCount = len(report.Records)
	report.Performance.UnstableGroupCount = report.Summary.Total - report.Summary.Statuses["PASS"]
	if report.Performance.UnstableGroupCount < 0 {
		report.Performance.UnstableGroupCount = report.Summary.Total
	}
}

func emptyProofSummary() ProofSummary {
	return ProofSummary{Completeness: map[string]int{}, ByCategory: map[string]int{}, MissingRequired: []ProofGap{}, FailedRequired: []ProofGap{}}
}

func recoverPendingCycle(c *config.Config, member config.Member, historyPath string, history historyState, now time.Time) (*Report, string, error) {
	pending := history.Pending
	if pending == nil {
		return nil, "", errors.New("no pending cycle to recover")
	}
	runDir := filepath.Join(c.ArtifactRoot, filepath.FromSlash(pending.RunPath))
	if err := safety.EnsureHistoryCycle(member, historyCycleIntent(*pending)); err != nil {
		return nil, "", err
	}
	if err := safety.ValidateHistoryCycles(member, pending.Cycle); err != nil {
		return nil, "", err
	}
	if err := safety.EnsureDir(filepath.Dir(runDir), 0700); err != nil {
		return nil, "", err
	}
	if info, err := os.Lstat(runDir); errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(runDir, 0700); err != nil {
			return nil, "", err
		}
	} else if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0700 {
		return nil, "", errors.New("pending cycle directory is unsafe")
	}
	after, err := safety.StateFingerprint(member.StateDir)
	if err != nil {
		return nil, "", err
	}
	reportPath := filepath.Join(runDir, "report.json")
	var report *Report
	var reportRaw []byte
	var htmlSHA string
	var recoveryErr error
	finalReportFormat := pending.ReportFormat
	if _, err := os.Lstat(reportPath); err == nil {
		reportRaw, err = readPrivateRegular(reportPath, maxReportBytes)
		if err != nil {
			return nil, "", err
		}
		currentFormat := pending.ReportFormat == reportFormatV2
		if currentFormat {
			if _, err := contracts.Validate("kova.report.v1", reportRaw); err != nil {
				return nil, "", fmt.Errorf("pending current-format report is invalid: %w", err)
			}
		} else if pending.ReportFormat != "" {
			return nil, "", errors.New("pending cycle report format is unsupported")
		} else if _, strictErr := contracts.Validate("kova.report.v1", reportRaw); strictErr == nil {
			// A prior recovery may have migrated a legacy pending event and
			// crashed after publishing the v2 report but before finalization.
			currentFormat = true
			finalReportFormat = reportFormatV2
		} else if _, err := contracts.ValidateHistoricalKovaReport(reportRaw); err != nil {
			return nil, "", fmt.Errorf("pending legacy report is invalid: %w", err)
		}
		report = &Report{}
		if err := json.Unmarshal(reportRaw, report); err != nil || report.FieldFleet.MemberID != member.ID || report.FieldFleet.Cycle != pending.Cycle || report.FieldFleet.Continuity.BeforeFingerprint != pending.BeforeFingerprint || report.FieldFleet.Continuity.AfterFingerprint != after {
			return nil, "", errors.New("pending cycle report does not match current state")
		}
		if err := verifyArtifactManifest(runDir, report.FieldFleet.ArtifactManifestSHA256); err != nil {
			return nil, "", err
		}
		var htmlRaw []byte
		if currentFormat {
			if !hexCommit(report.FieldFleet.KovaReviewedCommit) {
				return nil, "", errors.New("pending current-format report identity is invalid")
			}
			htmlRaw, err = writeOrVerifyReportCompanions(report, runDir)
		} else {
			htmlRaw, err = renderReportHTML(report)
			if err == nil {
				err = writeOrVerifyCanonical(filepath.Join(runDir, "report.html"), htmlRaw, "HTML")
			}
		}
		if err != nil {
			return nil, "", err
		}
		digest := sha256.Sum256(htmlRaw)
		htmlSHA = hex.EncodeToString(digest[:])
	} else if errors.Is(err, os.ErrNotExist) {
		finalReportFormat = reportFormatV2
		recoveryErr = errors.New("recovered an interrupted fleet cycle; inspect the failure evidence before starting another cycle")
		report = newReport(member, pending.Cycle, now, pending.RunPath, pending.BeforeFingerprint, pending.BeforeFingerprint, true)
		report.FieldFleet.Continuity.AfterFingerprint = after
		if _, verifyErr := safety.VerifyEnrollment(member); verifyErr != nil {
			report.FieldFleet.Continuity.CanaryValid = false
		}
		interrupted := task{phase: "interrupted-cycle", command: config.Command{Contract: "fieldfleet.pending.v1"}}
		phase := PhaseEvidence{Phase: interrupted.phase, Status: "FAIL", Contract: interrupted.command.Contract, ExitCode: -1, FailureKind: "interrupted"}
		report.FieldFleet.Phases = append(report.FieldFleet.Phases, phase)
		report.Records = append(report.Records, recordFor(member, interrupted, phase))
		recalculateReportSummary(report)
		reportPath, reportRaw, htmlSHA, err = writeReportArtifacts(report, runDir)
		if err != nil {
			return nil, "", err
		}
	} else {
		return nil, "", err
	}
	if recoveryErr == nil && report.Summary.Statuses["PASS"] != report.Summary.Total {
		recoveryErr = errors.New("one or more fleet phases failed")
	}
	reportDigest := sha256.Sum256(reportRaw)
	var companionSHA map[string]string
	if finalReportFormat == reportFormatV2 {
		companionSHA, err = reportCompanionDigests(runDir)
		if err != nil {
			return nil, "", err
		}
	}
	final := historyEntry{SchemaVersion: "fieldfleet.history.v2", Event: "final", Cycle: pending.Cycle, BeforeFingerprint: pending.BeforeFingerprint, AfterFingerprint: after, RunPath: pending.RunPath, ReportSHA256: hex.EncodeToString(reportDigest[:]), HTMLSHA256: htmlSHA, RecordedAt: now.UTC().Format(time.RFC3339Nano), ReportFormat: finalReportFormat, CompanionSHA256: companionSHA}
	if _, err := appendHistory(historyPath, final, history.LastSHA); err != nil {
		return nil, "", err
	}
	return report, reportPath, recoveryErr
}

func writeArtifactManifest(runDir string) (string, bool, error) {
	if err := syncRunArtifacts(runDir); err != nil {
		return "", false, err
	}
	manifestPath := filepath.Join(runDir, "artifact-manifest.json")
	if _, err := os.Lstat(manifestPath); err == nil {
		raw, readErr := readPrivateRegular(manifestPath, maxReportBytes)
		if readErr != nil {
			return "", false, readErr
		}
		digest := sha256.Sum256(raw)
		expected := hex.EncodeToString(digest[:])
		if err := verifyArtifactManifest(runDir, expected); err != nil {
			return "", false, err
		}
		var recorded artifactManifest
		if err := json.Unmarshal(raw, &recorded); err != nil {
			return "", false, err
		}
		return expected, recorded.Degraded, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, err
	}
	manifest, err := buildArtifactManifest(runDir)
	if err != nil {
		return "", false, err
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", false, err
	}
	raw = append(raw, '\n')
	if err := writeExclusive(manifestPath, raw, 0600); err != nil {
		return "", false, err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), manifest.Degraded, nil
}

func syncRunArtifacts(runDir string) error {
	directories := []string{}
	err := filepath.Walk(runDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			// The manifest builder records unreadable subtrees. Continuing here
			// keeps a bad adapter artifact from stranding a pending cycle.
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		if info.IsDir() {
			directories = append(directories, path)
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		file, err := os.Open(path)
		if err != nil {
			// The degraded manifest builder records unreadable adapter artifacts.
			// Do not let their policy violation strand the pending lifecycle event.
			return nil
		}
		syncErr := file.Sync()
		closeErr := file.Close()
		return errors.Join(syncErr, closeErr)
	})
	if err != nil {
		return err
	}
	for index := len(directories) - 1; index >= 0; index-- {
		directory, err := os.Open(directories[index])
		if err != nil {
			// Unsafe child directory permissions are recorded by the tree receipt;
			// the private run root itself is validated before this function.
			continue
		}
		syncErr := directory.Sync()
		closeErr := directory.Close()
		if err := errors.Join(syncErr, closeErr); err != nil {
			return err
		}
	}
	return nil
}

func buildArtifactManifest(runDir string) (artifactManifest, error) {
	manifest := artifactManifest{SchemaVersion: "fieldfleet.artifactManifest.v1", Entries: []artifactManifestEntry{}}
	treeHash := sha256.New()
	seenPaths := map[string]bool{}
	var hashedBytes int64
	var hashedFiles int
	err := filepath.Walk(runDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			rel, relErr := filepath.Rel(runDir, path)
			if relErr != nil {
				return relErr
			}
			rel = filepath.ToSlash(rel)
			if info != nil && info.IsDir() {
				manifest.Violations.UnreadableDirectories++
			} else {
				manifest.Violations.UnreadableFiles++
			}
			if !seenPaths[rel] {
				seenPaths[rel] = true
				manifest.Tree.EntryCount++
				fmt.Fprintf(treeHash, "unreadable\x00%s\x00", rel)
			}
			return nil
		}
		rel, err := filepath.Rel(runDir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if filepath.Dir(rel) == "." && strings.HasPrefix(rel, ".field-fleet-pending-") {
			return nil
		}
		if rel == "artifact-manifest.json" || rel == "artifact-index.json" || rel == "report.json" || rel == "report.html" || rel == "report.md" || rel == "report.summary.json" {
			return nil
		}
		seenPaths[rel] = true
		kind := "special"
		contentDigest := "metadata-only"
		if info.IsDir() {
			kind = "directory"
		} else if info.Mode()&os.ModeSymlink != 0 {
			kind = "symlink"
			manifest.Violations.UnsupportedFiles++
			if target, readErr := os.Readlink(path); readErr == nil {
				targetDigest := sha256.Sum256([]byte(target))
				contentDigest = hex.EncodeToString(targetDigest[:])
			}
		} else if info.Mode().IsRegular() {
			kind = "regular"
			canHash := info.Size() >= 0
			if hashedFiles >= maxManifestFiles {
				manifest.Violations.HashFileLimit = true
				canHash = false
			}
			if info.Size() < 0 || info.Size() > maxManifestBytes-hashedBytes {
				manifest.Violations.HashByteLimit = true
				canHash = false
			}
			if !canHash {
				contentDigest = "not-hashed-envelope"
			} else {
				hashedFiles++
				hashedBytes += info.Size()
				digest, readErr := hashRegularArtifact(path)
				if readErr != nil {
					manifest.Violations.UnreadableFiles++
					contentDigest = "unreadable"
				} else {
					contentDigest = digest
				}
			}
		} else {
			manifest.Violations.UnsupportedFiles++
		}
		if info.Mode().Perm()&0077 != 0 {
			manifest.Violations.UnsafePermissions++
		}
		manifest.Tree.EntryCount++
		entrySize := info.Size()
		if info.IsDir() {
			entrySize = 0
		}
		if entrySize > 0 {
			if manifest.Tree.TotalBytes > math.MaxInt64-entrySize {
				manifest.Tree.TotalBytes = math.MaxInt64
				manifest.Violations.HashByteLimit = true
			} else {
				manifest.Tree.TotalBytes += entrySize
			}
		}
		fmt.Fprintf(treeHash, "%s\x00%s\x00%04o\x00%d\x00%s\x00", kind, rel, info.Mode().Perm(), entrySize, contentDigest)
		if kind != "regular" || info.Mode().Perm()&0077 != 0 || !hexDigest(contentDigest) {
			return nil
		}
		manifest.Entries = append(manifest.Entries, artifactManifestEntry{Path: rel, Bytes: info.Size(), Mode: fmt.Sprintf("%04o", info.Mode().Perm()), SHA256: contentDigest})
		return nil
	})
	if err != nil {
		return artifactManifest{}, err
	}
	sort.Slice(manifest.Entries, func(i, j int) bool { return manifest.Entries[i].Path < manifest.Entries[j].Path })
	manifest.Tree.SHA256 = hex.EncodeToString(treeHash.Sum(nil))
	manifest.Degraded = artifactManifestDegraded(manifest.Violations)
	return manifest, nil
}

func hashRegularArtifact(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	digest := sha256.New()
	_, copyErr := io.Copy(digest, file)
	closeErr := file.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func artifactManifestDegraded(violations artifactViolationSummary) bool {
	return violations.UnsafePermissions > 0 || violations.UnsupportedFiles > 0 || violations.UnreadableFiles > 0 || violations.UnreadableDirectories > 0 || violations.HashFileLimit || violations.HashByteLimit
}

func verifyArtifactManifest(runDir, expectedSHA string) error {
	if !hexDigest(expectedSHA) {
		return errors.New("report artifact manifest digest is invalid")
	}
	raw, err := readPrivateRegular(filepath.Join(runDir, "artifact-manifest.json"), maxReportBytes)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != expectedSHA {
		return errors.New("artifact manifest digest mismatch")
	}
	var recorded artifactManifest
	if err := json.Unmarshal(raw, &recorded); err != nil || recorded.SchemaVersion != "fieldfleet.artifactManifest.v1" || !hexDigest(recorded.Tree.SHA256) || recorded.Degraded != artifactManifestDegraded(recorded.Violations) {
		return errors.New("artifact manifest is invalid")
	}
	actual, err := buildArtifactManifest(runDir)
	if err != nil {
		return err
	}
	recordedRaw, _ := json.Marshal(recorded)
	actualRaw, _ := json.Marshal(actual)
	if !bytes.Equal(recordedRaw, actualRaw) {
		return errors.New("retained run artifacts do not match the manifest")
	}
	return nil
}

func verifyFinalizedRun(artifactRoot, memberID string, entry historyEntry) error {
	if !hexDigest(entry.HTMLSHA256) {
		return errors.New("append-only history HTML digest is invalid")
	}
	runDir := filepath.Join(artifactRoot, filepath.FromSlash(entry.RunPath))
	reportRaw, err := readPrivateRegular(filepath.Join(runDir, "report.json"), maxReportBytes)
	if err != nil {
		return fmt.Errorf("verify historical report: %w", err)
	}
	digest := sha256.Sum256(reportRaw)
	if hex.EncodeToString(digest[:]) != entry.ReportSHA256 {
		return errors.New("historical report digest mismatch")
	}
	if _, err := contracts.ValidateHistoricalKovaReport(reportRaw); err != nil {
		return fmt.Errorf("historical Kova report is invalid: %w", err)
	}
	var report Report
	if err := json.Unmarshal(reportRaw, &report); err != nil || report.FieldFleet.MemberID != memberID || report.FieldFleet.Cycle != entry.Cycle || report.FieldFleet.Continuity.BeforeFingerprint != entry.BeforeFingerprint || report.FieldFleet.Continuity.AfterFingerprint != entry.AfterFingerprint {
		return errors.New("historical report identity does not match the ledger")
	}
	if err := verifyArtifactManifest(runDir, report.FieldFleet.ArtifactManifestSHA256); err != nil {
		return err
	}
	var htmlRaw []byte
	if entry.ReportFormat == reportFormatV2 {
		if err := verifyReportCompanionDigests(runDir, entry.CompanionSHA256); err != nil {
			return err
		}
		htmlRaw, err = readPrivateRegular(filepath.Join(runDir, "report.html"), maxReportBytes)
	} else if entry.ReportFormat == "" {
		htmlRaw, err = readPrivateRegular(filepath.Join(runDir, "report.html"), maxReportBytes)
	} else {
		return errors.New("historical report format is unsupported")
	}
	if err != nil {
		return err
	}
	htmlDigest := sha256.Sum256(htmlRaw)
	if hex.EncodeToString(htmlDigest[:]) != entry.HTMLSHA256 {
		return errors.New("historical HTML report digest mismatch")
	}
	return nil
}

func readPrivateRegular(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 || info.Size() < 0 || info.Size() > maxBytes {
		return nil, fmt.Errorf("private artifact %q is unsafe", path)
	}
	return os.ReadFile(path)
}

func readHistory(path, artifactRoot, memberID string) (historyState, error) {
	state := historyState{}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return historyState{}, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0700 {
		return historyState{}, errors.New("append-only history directory is unsafe")
	}
	files, err := os.ReadDir(path)
	if err != nil {
		return historyState{}, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name() < files[j].Name() })
	var total int64
	for _, file := range files {
		if strings.HasPrefix(file.Name(), ".field-fleet-pending-") {
			continue
		}
		if file.IsDir() {
			return historyState{}, errors.New("append-only history contains an unexpected directory")
		}
		eventPath := filepath.Join(path, file.Name())
		eventInfo, err := os.Lstat(eventPath)
		if err != nil || !eventInfo.Mode().IsRegular() || eventInfo.Mode().Perm() != 0400 {
			return historyState{}, errors.New("append-only history event is not read-only")
		}
		line, err := readPrivateRegular(eventPath, maxHistoryLine)
		if err != nil {
			return historyState{}, err
		}
		total += int64(len(line))
		if total > maxHistoryBytes {
			return historyState{}, errors.New("append-only history exceeds its size bound")
		}
		var entry historyEntry
		if json.Unmarshal(line, &entry) != nil {
			return historyState{}, errors.New("append-only history is corrupt")
		}
		expectedName, err := historyEventFilename(entry)
		if err != nil || file.Name() != expectedName {
			return historyState{}, errors.New("append-only history filename is corrupt")
		}
		_, timeErr := time.Parse(time.RFC3339Nano, entry.RecordedAt)
		expectedCycle := state.LastFinal.Cycle + 1
		if entry.SchemaVersion != "fieldfleet.history.v2" || entry.Cycle != expectedCycle || entry.RunPath != filepath.ToSlash(filepath.Join("runs", memberID, fmt.Sprintf("cycle-%06d", entry.Cycle))) || entry.PreviousSHA256 != state.LastSHA || timeErr != nil {
			return historyState{}, errors.New("append-only history identity or hash chain is corrupt")
		}
		switch entry.Event {
		case "pending":
			if state.Pending != nil || !hexDigest(entry.BeforeFingerprint) || entry.AfterFingerprint != "" || entry.ReportSHA256 != "" || entry.HTMLSHA256 != "" || len(entry.CompanionSHA256) != 0 || entry.ReportFormat != "" && entry.ReportFormat != reportFormatV2 {
				return historyState{}, errors.New("append-only history pending event is corrupt")
			}
			copy := entry
			state.Pending = &copy
			state.Starts = append(state.Starts, entry)
		case "final":
			formatMatches := state.Pending != nil && (state.Pending.ReportFormat == entry.ReportFormat || state.Pending.ReportFormat == "" && entry.ReportFormat == reportFormatV2)
			if state.Pending == nil || state.Pending.Cycle != entry.Cycle || state.Pending.BeforeFingerprint != entry.BeforeFingerprint || !formatMatches || !hexDigest(entry.AfterFingerprint) || !hexDigest(entry.ReportSHA256) || !hexDigest(entry.HTMLSHA256) || entry.ReportFormat == reportFormatV2 && len(entry.CompanionSHA256) != 4 || entry.ReportFormat == "" && len(entry.CompanionSHA256) != 0 {
				return historyState{}, errors.New("append-only history final event is corrupt")
			}
			if err := verifyFinalizedRun(artifactRoot, memberID, entry); err != nil {
				return historyState{}, err
			}
			state.LastFinal = entry
			state.Pending = nil
		default:
			return historyState{}, errors.New("append-only history event is invalid")
		}
		digest := sha256.Sum256(line)
		state.LastSHA = hex.EncodeToString(digest[:])
	}
	return state, nil
}

func appendHistory(path string, entry historyEntry, previousSHA string) (string, error) {
	if err := safety.EnsureDir(path, 0700); err != nil {
		return "", err
	}
	entry.PreviousSHA256 = previousSHA
	raw, err := json.Marshal(entry)
	if err != nil {
		return "", err
	}
	name, err := historyEventFilename(entry)
	if err != nil {
		return "", err
	}
	if err := writeExclusive(filepath.Join(path, name), raw, 0400); err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func historyEventFilename(entry historyEntry) (string, error) {
	if entry.Cycle <= 0 {
		return "", errors.New("invalid history cycle")
	}
	switch entry.Event {
	case "pending":
		return fmt.Sprintf("%020d-0-pending.json", entry.Cycle), nil
	case "final":
		return fmt.Sprintf("%020d-1-final.json", entry.Cycle), nil
	default:
		return "", errors.New("invalid history event")
	}
}

func writeExclusive(path string, raw []byte, mode os.FileMode) error {
	if _, err := os.Lstat(path); err == nil {
		return os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	nonce := make([]byte, 12)
	if _, err := cryptorand.Read(nonce); err != nil {
		return err
	}
	tmpPath := filepath.Join(filepath.Dir(path), ".field-fleet-pending-"+hex.EncodeToString(nonce))
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := publishNoReplace(tmpPath, path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	syncErr := dir.Sync()
	closeErr := dir.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func RenderReport(reportPath, outputPath string) error {
	info, err := os.Lstat(reportPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("report input must be a regular file")
	}
	if info.Size() < 1 || info.Size() > maxReportBytes {
		return errors.New("report input exceeds the supported size")
	}
	raw, err := os.ReadFile(reportPath)
	if err != nil {
		return err
	}
	if _, err := contracts.Validate("kova.report.v1", raw); err != nil {
		return err
	}
	var report Report
	if err := json.Unmarshal(raw, &report); err != nil {
		return err
	}
	if report.FieldFleet.SchemaVersion != ExtensionSchema {
		return errors.New("report lacks fieldFleet evidence extension")
	}
	outputDir := filepath.Dir(outputPath)
	outputInfo, err := os.Lstat(outputDir)
	if err != nil || !outputInfo.IsDir() || outputInfo.Mode()&os.ModeSymlink != 0 || outputInfo.Mode().Perm() != 0700 {
		return errors.New("render output parent must be an existing private directory")
	}
	rendered, err := renderReportHTML(&report)
	if err != nil {
		return err
	}
	return writeExclusive(outputPath, rendered, 0600)
}

func renderReportHTML(report *Report) ([]byte, error) {
	var rendered bytes.Buffer
	if err := darkTemplate.Execute(&rendered, report); err != nil {
		return nil, err
	}
	return rendered.Bytes(), nil
}

func hexDigest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

func hexCommit(value string) bool {
	if len(value) != 40 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

var darkTemplate = template.Must(template.New("report").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Field Fleet {{.FieldFleet.MemberID}} cycle {{.FieldFleet.Cycle}}</title>
<style>:root{color-scheme:dark;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#090d14;color:#d9e2f2}body{max-width:1050px;margin:0 auto;padding:2rem}h1{color:#7dd3fc}.card{background:#111827;border:1px solid #263449;border-radius:10px;padding:1rem;margin:.8rem 0}.PASS{color:#86efac}.FAIL{color:#fca5a5}.muted{color:#91a4bf}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:.7rem}code{overflow-wrap:anywhere}</style></head>
<body><h1>Field Fleet / Field Canary</h1><p class="muted">{{.FieldFleet.MemberID}} · {{.FieldFleet.Track}} · cycle {{.FieldFleet.Cycle}} · {{.GeneratedAt}}</p>
<div class="card"><strong>State continuity</strong><p>canary valid: {{.FieldFleet.Continuity.CanaryValid}} · prior match: {{.FieldFleet.Continuity.MatchesPreviousAfter}}</p><code>{{.FieldFleet.Continuity.BeforeFingerprint}} → {{.FieldFleet.Continuity.AfterFingerprint}}</code></div>
<div class="grid">{{range .FieldFleet.Phases}}<div class="card"><strong>{{.Phase}} {{.LaneID}}</strong><p class="{{.Status}}">{{.Status}}</p><span class="muted">{{.Contract}} · {{.DurationMS}}ms</span></div>{{end}}</div>
<p class="muted">Public report omits command arguments, environment, and raw output. Private artifacts are bounded and content-addressed.</p></body></html>`))

func EncodeJSON(w io.Writer, value any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(value)
}
