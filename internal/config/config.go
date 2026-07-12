package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/VACInc/field-fleet/internal/jsonstrict"
)

const SchemaVersion = "fieldfleet.config.v1"

const MaxChannelLanesPerMember = 8
const MaxProviderLanesPerMember = 8

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
var placeholderNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*$`)

type Config struct {
	SchemaVersion string   `json:"schemaVersion"`
	ArtifactRoot  string   `json:"artifactRoot"`
	Members       []Member `json:"members"`
	SourcePath    string   `json:"-"`
}

type Member struct {
	ID        string         `json:"id"`
	Track     string         `json:"track"`
	StateDir  string         `json:"stateDir"`
	Upgrade   Command        `json:"upgrade"`
	Smoke     Command        `json:"smoke"`
	Channels  []ChannelLane  `json:"channels"`
	Providers []ProviderLane `json:"providers"`
	Soak      Command        `json:"soak"`
}

type ChannelLane struct {
	ID           string  `json:"id"`
	Mode         string  `json:"mode"`
	ProviderID   string  `json:"providerId"`
	CrablineMode string  `json:"crablineMode"`
	Command      Command `json:"command"`
}

type ProviderLane struct {
	ID           string  `json:"id"`
	Engine       string  `json:"engine"`
	Model        string  `json:"model"`
	Quantization string  `json:"quantization"`
	ToolCalling  string  `json:"toolCalling"`
	Command      Command `json:"command"`
}

type Command struct {
	Argv           []string `json:"argv"`
	TimeoutSeconds int      `json:"timeoutSeconds"`
	Contract       string   `json:"contract"`
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if err := jsonstrict.RejectDuplicateKeys(raw); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("decode config: trailing JSON value")
		}
		return nil, fmt.Errorf("decode config trailing data: %w", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	c.SourcePath = abs
	base := filepath.Dir(abs)
	if strings.TrimSpace(c.ArtifactRoot) != "" {
		c.ArtifactRoot = resolve(base, c.ArtifactRoot)
	}
	for i := range c.Members {
		if strings.TrimSpace(c.Members[i].StateDir) != "" {
			c.Members[i].StateDir = resolve(base, c.Members[i].StateDir)
		}
		for _, command := range commandPointers(&c.Members[i]) {
			if len(command.Argv) > 0 && strings.Contains(command.Argv[0], string(filepath.Separator)) && !executableTemplateIsAbsolute(command.Argv[0]) {
				command.Argv[0] = resolve(base, command.Argv[0])
			}
		}
	}
	return &c, c.Validate()
}

func resolve(base, path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Clean(filepath.Join(base, path))
}

func (c *Config) Validate() error {
	var problems []string
	if c.SchemaVersion != SchemaVersion {
		problems = append(problems, "schemaVersion must be "+SchemaVersion)
	}
	if strings.TrimSpace(c.ArtifactRoot) == "" {
		problems = append(problems, "artifactRoot is required")
	}
	if len(c.Members) == 0 {
		problems = append(problems, "at least one member is required")
	}
	seen := map[string]bool{}
	for i, member := range c.Members {
		prefix := fmt.Sprintf("members[%d]", i)
		if !idPattern.MatchString(member.ID) {
			problems = append(problems, prefix+".id is invalid")
		}
		if seen[member.ID] {
			problems = append(problems, prefix+".id is duplicated")
		}
		seen[member.ID] = true
		if member.Track != "stable" && member.Track != "beta" && member.Track != "dev" {
			problems = append(problems, prefix+".track must be stable, beta, or dev")
		}
		if strings.TrimSpace(member.StateDir) == "" {
			problems = append(problems, prefix+".stateDir is required")
		}
		problems = append(problems, validateCommand(prefix+".upgrade", member.Upgrade, "base", "kova.run.receipt.v1")...)
		problems = append(problems, validateCommand(prefix+".smoke", member.Smoke, "base", "kova.report.v1")...)
		problems = append(problems, validateCommand(prefix+".soak", member.Soak, "base", "kova.report.v1")...)
		if len(member.Channels) > MaxChannelLanesPerMember {
			problems = append(problems, fmt.Sprintf("%s.channels supports at most %d lanes", prefix, MaxChannelLanesPerMember))
		}
		if len(member.Providers) > MaxProviderLanesPerMember {
			problems = append(problems, fmt.Sprintf("%s.providers supports at most %d lanes", prefix, MaxProviderLanesPerMember))
		}
		laneIDs := map[string]bool{}
		for j, lane := range member.Channels {
			p := fmt.Sprintf("%s.channels[%d]", prefix, j)
			if !idPattern.MatchString(lane.ID) || laneIDs[lane.ID] {
				problems = append(problems, p+".id is invalid or duplicated")
			}
			laneIDs[lane.ID] = true
			if lane.Mode != "mock" && lane.Mode != "live" {
				problems = append(problems, p+".mode must be mock or live")
			}
			if !safeLabel(lane.ProviderID, 160) {
				problems = append(problems, p+".providerId is required and must be safe")
			}
			if lane.CrablineMode != "probe" && lane.CrablineMode != "send" && lane.CrablineMode != "roundtrip" && lane.CrablineMode != "agent" {
				problems = append(problems, p+".crablineMode must be probe, send, roundtrip, or agent")
			}
			problems = append(problems, validateCommand(p+".command", lane.Command, "channel", "crabline.result.v1")...)
		}
		providerIDs := map[string]bool{}
		for j, lane := range member.Providers {
			p := fmt.Sprintf("%s.providers[%d]", prefix, j)
			if !idPattern.MatchString(lane.ID) || providerIDs[lane.ID] {
				problems = append(problems, p+".id is invalid or duplicated")
			}
			providerIDs[lane.ID] = true
			if lane.Engine != "ollama" && lane.Engine != "vllm" && lane.Engine != "llama.cpp" && lane.Engine != "hosted" {
				problems = append(problems, p+".engine must be ollama, vllm, llama.cpp, or hosted")
			}
			if !safeLabel(lane.Model, 160) || !safeLabel(lane.Quantization, 64) || (lane.ToolCalling != "native" && lane.ToolCalling != "prompt" && lane.ToolCalling != "none") {
				problems = append(problems, p+" requires model, quantization, and valid toolCalling")
			}
			problems = append(problems, validateCommand(p+".command", lane.Command, "provider", "fieldfleet.provider.receipt.v1")...)
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func validateCommand(name string, command Command, context string, requiredContract string) []string {
	var problems []string
	if len(command.Argv) > 128 {
		problems = append(problems, name+".argv exceeds 128 arguments")
	}
	if len(command.Argv) == 0 || strings.TrimSpace(command.Argv[0]) == "" {
		problems = append(problems, name+".argv requires an executable")
	} else if !executableTemplateIsAbsolute(command.Argv[0]) {
		problems = append(problems, name+".argv executable must resolve to an absolute path")
	}
	if command.TimeoutSeconds < 1 || command.TimeoutSeconds > 86400 {
		problems = append(problems, name+".timeoutSeconds must be 1..86400")
	}
	if command.Contract != requiredContract {
		problems = append(problems, name+".contract must be "+requiredContract)
	}
	for _, arg := range command.Argv {
		if len(arg) > 8192 || strings.ContainsRune(arg, 0) {
			problems = append(problems, name+".argv contains an oversized or NUL argument")
		}
		allowed := map[string]bool{"stateDir": true, "artifactDir": true, "contractPath": true, "memberId": true, "track": true, "cycle": true}
		if context == "channel" || context == "provider" {
			allowed["laneId"] = true
		}
		if context == "channel" {
			allowed["channelMode"] = true
		}
		if context == "provider" {
			allowed["engine"], allowed["model"], allowed["quantization"], allowed["toolCalling"] = true, true, true, true
		}
		placeholders, err := parsePlaceholders(arg)
		if err != nil {
			problems = append(problems, name+".argv contains malformed braces or a malformed placeholder")
			continue
		}
		for _, placeholder := range placeholders {
			if !allowed[placeholder] {
				problems = append(problems, fmt.Sprintf("%s.argv uses unavailable placeholder {%s}", name, placeholder))
			}
		}
	}
	return problems
}

func executableTemplateIsAbsolute(value string) bool {
	placeholders, err := parsePlaceholders(value)
	if err != nil {
		return false
	}
	expanded := value
	for _, placeholder := range placeholders {
		replacement := "value"
		switch placeholder {
		case "stateDir", "artifactDir", "contractPath":
			replacement = filepath.Join(string(filepath.Separator), "field-fleet", "absolute")
		}
		expanded = strings.ReplaceAll(expanded, "{"+placeholder+"}", replacement)
	}
	return filepath.IsAbs(expanded)
}

func parsePlaceholders(value string) ([]string, error) {
	result := []string{}
	for index := 0; index < len(value); {
		switch value[index] {
		case '{':
			end := strings.IndexByte(value[index+1:], '}')
			if end < 0 {
				return nil, errors.New("unterminated placeholder")
			}
			end += index + 1
			name := value[index+1 : end]
			if !placeholderNamePattern.MatchString(name) || strings.ContainsAny(name, "{}") {
				return nil, errors.New("malformed placeholder")
			}
			result = append(result, name)
			index = end + 1
		case '}':
			return nil, errors.New("unmatched closing brace")
		default:
			index++
		}
	}
	return result, nil
}

func safeLabel(value string, max int) bool {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > max {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func commandPointers(member *Member) []*Command {
	commands := []*Command{&member.Upgrade, &member.Smoke, &member.Soak}
	for i := range member.Channels {
		commands = append(commands, &member.Channels[i].Command)
	}
	for i := range member.Providers {
		commands = append(commands, &member.Providers[i].Command)
	}
	return commands
}

func (c *Config) Member(id string) (*Member, error) {
	for i := range c.Members {
		if c.Members[i].ID == id {
			return &c.Members[i], nil
		}
	}
	return nil, fmt.Errorf("unknown member %q", id)
}
