package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/cerberauth/reportx"
	cobrareportx "github.com/cerberauth/x/cobrax/reportx"
	"github.com/cerberauth/x/telemetryx"
	"github.com/spf13/cobra"
)

var diffFailOn string

// diffFinding mirrors reportx's on-disk JSON finding shape (see
// reportx/format/json.go) — just enough fields to key and describe a
// finding for drift comparison.
type diffFinding struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Severity    string            `json:"severity"`
	URL         string            `json:"url"`
	Parameter   string            `json:"parameter"`
	Description string            `json:"description"`
	Status      string            `json:"status"`
	Confidence  string            `json:"confidence"`
	Extra       map[string]string `json:"extra"`
}

type diffReport struct {
	Metadata struct {
		Target   string `json:"target"`
		ScanDate string `json:"scan_date"`
	} `json:"metadata"`
	Findings []diffFinding `json:"findings"`
}

func (f diffFinding) key() string {
	if f.ID != "" {
		return f.ID + "|" + f.URL + "|" + f.Parameter
	}
	return f.Title + "|" + f.URL + "|" + f.Parameter
}

// severity is the finding's severity, falling back to the severity hint a
// check reports for findings without a CVSS score.
func (f diffFinding) severity() string {
	if f.Severity != "" {
		return f.Severity
	}
	if s := f.Extra["severity"]; s != "" {
		return s
	}
	return "info"
}

// active reports whether the finding was observed, as opposed to the entries
// a report lists for finding types that were tested and found clean.
func (f diffFinding) active() bool {
	return f.Status == "" || f.Status == "active"
}

var severityRanks = map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

// failOnThreshold parses a --fail-on value: a severity, or "none" to never
// fail on findings. The returned rank is above every severity for "none".
func failOnThreshold(v string) (int, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "none" {
		return len(severityRanks) + 1, nil
	}
	if r, ok := severityRanks[v]; ok {
		return r, nil
	}
	return 0, fmt.Errorf("--fail-on must be one of: none, info, low, medium, high, critical")
}

func severityRank(s string) int {
	if r, ok := severityRanks[strings.ToLower(s)]; ok {
		return r
	}
	return severityRanks["info"]
}

type diffResult struct {
	Added, Removed, Changed []string
	// Regressions counts the added findings, and the findings whose severity
	// rose, that reach the --fail-on threshold.
	Regressions int
}

func compareFindings(before, after []diffFinding, threshold int, minConfidence reportx.Confidence) diffResult {
	beforeByKey := indexFindings(before)
	afterByKey := indexFindings(after)

	var res diffResult
	for k, f := range afterByKey {
		b, existed := beforeByKey[k]
		switch {
		case !existed:
			res.Added = append(res.Added, fmt.Sprintf("+ [%s] %s (%s)", f.severity(), f.Title, f.URL))
			if severityRank(f.severity()) >= threshold && reportx.Confidence(f.Confidence).AtLeast(minConfidence) {
				res.Regressions++
			}
		case b.severity() != f.severity():
			res.Changed = append(res.Changed, fmt.Sprintf("~ [%s -> %s] %s (%s)", b.severity(), f.severity(), f.Title, f.URL))
			if severityRank(f.severity()) > severityRank(b.severity()) && severityRank(f.severity()) >= threshold && reportx.Confidence(f.Confidence).AtLeast(minConfidence) {
				res.Regressions++
			}
		}
	}
	for k, f := range beforeByKey {
		if _, existed := afterByKey[k]; !existed {
			res.Removed = append(res.Removed, fmt.Sprintf("- [%s] %s (%s)", f.severity(), f.Title, f.URL))
		}
	}

	sort.Strings(res.Added)
	sort.Strings(res.Removed)
	sort.Strings(res.Changed)
	return res
}

var diffCmd = &cobra.Command{
	Use:   "diff <before.json> <after.json>",
	Short: "Compare two cache-detective JSON scans to detect cache-config drift",
	Long: `Compares two scans (each produced via "cache-detective scan --output-format json --output <file>")
over time, reporting findings that newly appeared, disappeared, or changed
severity between the two — cache-config drift detection.

Only findings that were observed are compared, not the finding types a scan
tested and found clean.

The command exits 1 when a finding appeared, or rose in severity, at or above
the --fail-on severity, with at least the --min-confidence confidence, so it
can gate a CI build.`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		minConfidence, err := cobrareportx.MinConfidenceFromFlags(cmd)
		if err != nil {
			return err
		}
		threshold, err := failOnThreshold(diffFailOn)
		if err != nil {
			return err
		}
		before, err := loadDiffReport(args[0])
		if err != nil {
			return err
		}
		after, err := loadDiffReport(args[1])
		if err != nil {
			return err
		}

		res := compareFindings(before.Findings, after.Findings, threshold, minConfidence)

		fmt.Fprintf(cmd.OutOrStdout(), "Target: %s -> %s\n\n", before.Metadata.Target, after.Metadata.Target)
		printSection(cmd, "Added", res.Added)
		printSection(cmd, "Removed", res.Removed)
		printSection(cmd, "Changed severity", res.Changed)

		if res.Regressions > 0 {
			telemetryx.Exit(cmd, 1)
		}
		return nil
	},
}

func init() {
	diffCmd.Flags().StringVar(&diffFailOn, "fail-on", "info", "Exit 1 when a finding appears or rises in severity at or above this level: none, info, low, medium, high or critical")
	cobrareportx.RegisterConfidenceFlag(diffCmd)
}

func printSection(cmd *cobra.Command, title string, lines []string) {
	fmt.Fprintf(cmd.OutOrStdout(), "%s (%d):\n", title, len(lines))
	for _, l := range lines {
		fmt.Fprintln(cmd.OutOrStdout(), "  "+l)
	}
	fmt.Fprintln(cmd.OutOrStdout())
}

func indexFindings(findings []diffFinding) map[string]diffFinding {
	out := make(map[string]diffFinding, len(findings))
	for _, f := range findings {
		if f.active() {
			out[f.key()] = f
		}
	}
	return out
}

func loadDiffReport(path string) (diffReport, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return diffReport{}, fmt.Errorf("diff: reading %s: %w", path, err)
	}
	var r diffReport
	if err := json.Unmarshal(data, &r); err != nil {
		return diffReport{}, fmt.Errorf("diff: parsing %s: %w", path, err)
	}
	return r, nil
}
