// Package report writes scan results as text, JSON or SARIF.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/sumitroajiprabowo/skillsniffer/internal/finding"
	"github.com/sumitroajiprabowo/skillsniffer/internal/rules"
	"github.com/sumitroajiprabowo/skillsniffer/internal/scanner"
)

// Text writes a report meant for a person at a terminal.
func Text(w io.Writer, results []scanner.Result, color bool) {
	paint := func(code, s string) string {
		if !color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	sevColor := map[finding.Severity]string{
		finding.Critical: "1;35", finding.High: "1;31", finding.Medium: "1;33", finding.Low: "36", finding.Info: "2",
	}
	for i, r := range results {
		if i > 0 {
			fmt.Fprintln(w)
		}
		noun := "files"
		if r.Files == 1 {
			noun = "file"
		}
		fmt.Fprintf(w, "%s  %d %s\n", paint("1", r.Target), r.Files, noun)
		hidden := func() {
			if r.HiddenInTests > 0 {
				fmt.Fprintln(w, paint("2", fmt.Sprintf("\n  %d finding(s) in test files not shown; add --include-tests to see them.", r.HiddenInTests)))
			}
			if n := len(r.SkippedDeps); n > 0 {
				fmt.Fprintln(w, paint("2", fmt.Sprintf("\n  %d dependency folder(s) not scanned, such as %s; add --include-deps to scan them.", n, r.SkippedDeps[0])))
			}
			if len(r.Unreadable) > 0 {
				fmt.Fprintln(w, paint("33", fmt.Sprintf("\n  %d file(s) could not be read and were not checked:", len(r.Unreadable))))
				for _, u := range r.Unreadable {
					fmt.Fprintln(w, paint("2", "    "+u))
				}
			}
		}
		if len(r.Findings) == 0 {
			fmt.Fprintln(w, paint("32", "  No findings."))
			hidden()
			continue
		}
		for _, f := range r.Findings {
			loc := f.Path
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.Path, f.Line)
			}
			sev := strings.ToUpper(f.Severity.String())
			fmt.Fprintf(w, "\n  %s  %s  %s\n", paint(sevColor[f.Severity], fmt.Sprintf("%-8s", sev)), paint("2", f.RuleID), paint("1", f.Title))
			fmt.Fprintf(w, "            %s\n", loc)
			if f.Evidence != "" && f.Evidence != f.Path {
				fmt.Fprintf(w, "            %s\n", paint("2", f.Evidence))
			}
			fmt.Fprintf(w, "            %s\n", f.Why)
		}
		hidden()
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, Summary(results))
}

// Summary is one line such as "3 findings: 1 critical, 2 high."
func Summary(results []scanner.Result) string {
	counts := map[finding.Severity]int{}
	total := 0
	for _, r := range results {
		for _, f := range r.Findings {
			counts[f.Severity]++
			total++
		}
	}
	if total == 0 {
		return "No findings. That means none of skillsniffer's checks matched, not that the code is safe; still read what you install."
	}
	var parts []string
	for s := finding.Critical; s >= finding.Info; s-- {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	noun := "findings"
	if total == 1 {
		noun = "finding"
	}
	return fmt.Sprintf("%d %s: %s.", total, noun, strings.Join(parts, ", "))
}

// JSON writes the results as indented JSON.
func JSON(w io.Writer, results []scanner.Result, version string) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Tool    string           `json:"tool"`
		Version string           `json:"version"`
		Results []scanner.Result `json:"results"`
	}{"skillsniffer", version, results})
}

// SARIF writes SARIF 2.1.0, the format GitHub code scanning reads.
func SARIF(w io.Writer, results []scanner.Result, version string) error {
	type msg struct {
		Text string `json:"text"`
	}
	type rule struct {
		ID               string `json:"id"`
		Name             string `json:"name"`
		ShortDescription msg    `json:"shortDescription"`
		FullDescription  msg    `json:"fullDescription"`
		HelpURI          string `json:"helpUri"`
		Default          struct {
			Level string `json:"level"`
		} `json:"defaultConfiguration"`
		Properties map[string]any `json:"properties"`
	}
	type region struct {
		StartLine int `json:"startLine"`
	}
	type physical struct {
		Artifact struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region *region `json:"region,omitempty"`
	}
	type location struct {
		Physical physical `json:"physicalLocation"`
	}
	type result struct {
		RuleID    string     `json:"ruleId"`
		Level     string     `json:"level"`
		Message   msg        `json:"message"`
		Locations []location `json:"locations"`
	}

	used := map[string]bool{}
	var out []result
	for _, r := range results {
		for _, f := range r.Findings {
			used[f.RuleID] = true
			var loc location
			loc.Physical.Artifact.URI = f.Path
			if f.Line > 0 {
				loc.Physical.Region = &region{StartLine: f.Line}
			}
			text := f.Title + ". " + f.Why
			if f.Evidence != "" {
				text += " Found: " + f.Evidence
			}
			out = append(out, result{RuleID: f.RuleID, Level: level(f.Severity), Message: msg{text}, Locations: []location{loc}})
		}
	}
	ids := make([]string, 0, len(used))
	for id := range used {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var rs []rule
	for _, id := range ids {
		def, _ := rules.ByID(id)
		var x rule
		x.ID, x.Name = def.ID, def.Title
		x.ShortDescription = msg{def.Title}
		x.FullDescription = msg{def.Why}
		x.HelpURI = "https://github.com/sumitroajiprabowo/skillsniffer/blob/main/docs/rules.md#" + strings.ToLower(def.ID)
		x.Default.Level = level(def.Severity)
		x.Properties = map[string]any{"security-severity": securitySeverity(def.Severity), "tags": []string{"security"}}
		rs = append(rs, x)
	}
	if out == nil {
		out = []result{}
	}
	if rs == nil {
		rs = []rule{}
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":           "skillsniffer",
				"version":        version,
				"informationUri": "https://github.com/sumitroajiprabowo/skillsniffer",
				"rules":          rs,
			}},
			"results": out,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func level(s finding.Severity) string {
	switch {
	case s >= finding.High:
		return "error"
	case s == finding.Medium:
		return "warning"
	default:
		return "note"
	}
}

// securitySeverity maps to the 0-10 score GitHub uses to label alerts.
func securitySeverity(s finding.Severity) string {
	return map[finding.Severity]string{
		finding.Critical: "9.5", finding.High: "8.0", finding.Medium: "5.5", finding.Low: "3.0", finding.Info: "1.0",
	}[s]
}
