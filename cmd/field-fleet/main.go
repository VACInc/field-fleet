package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/VACInc/field-fleet/internal/config"
	"github.com/VACInc/field-fleet/internal/fleet"
	"github.com/VACInc/field-fleet/internal/safety"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "field-fleet:", redactCLIError(err))
		os.Exit(1)
	}
}

func redactCLIError(err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	switch {
	case strings.Contains(message, "state continuity failure"):
		return "state continuity failure; private details withheld"
	case strings.Contains(message, "recovered an interrupted fleet cycle"):
		return "recovered an interrupted fleet cycle; private details withheld"
	case strings.Contains(message, "one or more fleet phases failed"):
		return "one or more fleet phases failed; inspect the private run report"
	case strings.Contains(message, "member is locked"):
		return "fleet member is locked by another run"
	default:
		return "operation failed; private details withheld"
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		usage(stderr)
		return errors.New("a command is required")
	}
	switch args[0] {
	case "validate":
		fs := privateFlagSet("validate")
		path := fs.String("config", "", "fleet JSON config")
		if err := parseNoOperands(fs, args[1:]); err != nil {
			return err
		}
		c, err := loadAndValidate(*path)
		if err != nil {
			return err
		}
		return fleet.EncodeJSON(stdout, map[string]any{"schemaVersion": "fieldfleet.validation.v1", "ok": true, "members": len(c.Members)})
	case "plan":
		fs := privateFlagSet("plan")
		path := fs.String("config", "", "fleet JSON config")
		if err := parseNoOperands(fs, args[1:]); err != nil {
			return err
		}
		c, err := loadAndValidate(*path)
		if err != nil {
			return err
		}
		return fleet.EncodeJSON(stdout, fleet.BuildPlan(c))
	case "enroll":
		fs := privateFlagSet("enroll")
		path := fs.String("config", "", "fleet JSON config")
		memberID := fs.String("member", "", "member id")
		execute := fs.Bool("execute", false, "create or validate persistent enrollment")
		if err := parseNoOperands(fs, args[1:]); err != nil {
			return err
		}
		c, err := loadAndValidate(*path)
		if err != nil {
			return err
		}
		member, err := c.Member(*memberID)
		if err != nil {
			return err
		}
		if !*execute {
			return fleet.EncodeJSON(stdout, map[string]any{"schemaVersion": "fieldfleet.enrollment.plan.v1", "mode": "dry-run", "memberId": member.ID, "track": member.Track, "statePersistence": "standing"})
		}
		enrollment, err := safety.Enroll(*member, time.Now())
		if err != nil {
			return err
		}
		return fleet.EncodeJSON(stdout, enrollment)
	case "run":
		fs := privateFlagSet("run")
		path := fs.String("config", "", "fleet JSON config")
		memberID := fs.String("member", "", "member id")
		execute := fs.Bool("execute", false, "execute configured argv commands")
		if err := parseNoOperands(fs, args[1:]); err != nil {
			return err
		}
		c, err := loadAndValidate(*path)
		if err != nil {
			return err
		}
		if _, err := c.Member(*memberID); err != nil {
			return err
		}
		if !*execute {
			plan := fleet.BuildPlan(c)
			for _, member := range plan.Members {
				if member.ID == *memberID {
					return fleet.EncodeJSON(stdout, map[string]any{"schemaVersion": "fieldfleet.run.dry.v1", "mode": "dry-run", "phaseOrder": plan.PhaseOrder, "member": member})
				}
			}
		}
		report, reportPath, runErr := fleet.Run(c, *memberID, true, time.Now())
		if report == nil {
			return runErr
		}
		reportRef, relErr := filepath.Rel(c.ArtifactRoot, reportPath)
		if relErr != nil || reportRef == "." || reportRef == ".." || len(reportRef) >= 3 && reportRef[:3] == ".."+string(filepath.Separator) {
			reportRef = "runs/" + report.FieldFleet.MemberID + "/cycle-report.json"
		}
		receipt := map[string]any{"schemaVersion": "fieldfleet.run.receipt.v1", "runId": report.RunID, "reportPath": filepath.ToSlash(reportRef), "summary": report.Summary}
		return completeRun(stdout, receipt, runErr)
	case "render":
		fs := privateFlagSet("render")
		input := fs.String("input", "", "kova.report.v1 JSON")
		output := fs.String("output", "", "dark HTML output")
		execute := fs.Bool("execute", false, "write the rendered report")
		if err := parseNoOperands(fs, args[1:]); err != nil {
			return err
		}
		if *input == "" || *output == "" {
			return errors.New("--input and --output are required")
		}
		if !*execute {
			return fleet.EncodeJSON(stdout, map[string]any{"schemaVersion": "fieldfleet.render.plan.v1", "mode": "dry-run", "inputContract": "kova.report.v1", "outputFormat": "dark-html"})
		}
		if err := fleet.RenderReport(*input, *output); err != nil {
			return err
		}
		return fleet.EncodeJSON(stdout, map[string]any{"schemaVersion": "fieldfleet.render.receipt.v1", "written": true, "outputFormat": "dark-html"})
	case "help", "-h", "--help":
		usage(stdout)
		return nil
	default:
		usage(stderr)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func privateFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parseNoOperands(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	return nil
}

func completeRun(stdout io.Writer, receipt any, runErr error) error {
	return errors.Join(runErr, fleet.EncodeJSON(stdout, receipt))
}

func loadAndValidate(path string) (*config.Config, error) {
	if path == "" {
		return nil, errors.New("--config is required")
	}
	c, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	if err := safety.ValidatePaths(c); err != nil {
		return nil, err
	}
	return c, nil
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: field-fleet <validate|plan|enroll|run|render> [flags]")
}
