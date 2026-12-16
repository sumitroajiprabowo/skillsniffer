// Package cli is the skillsniffer command line.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/sumitroajiprabowo/skillsniffer/internal/fetch"
	"github.com/sumitroajiprabowo/skillsniffer/internal/finding"
	"github.com/sumitroajiprabowo/skillsniffer/internal/report"
	"github.com/sumitroajiprabowo/skillsniffer/internal/rules"
	"github.com/sumitroajiprabowo/skillsniffer/internal/scanner"
)

// Exit codes.
const (
	OK       = 0
	Findings = 1
	Error    = 2
)

const usage = `skillsniffer checks AI agent skills, plugins and configs before you install them.

Usage:
  skillsniffer [scan] [flags] <path | github-url>...
  skillsniffer rules [--markdown]
  skillsniffer version

Examples:
  skillsniffer ./my-skill
  skillsniffer ~/.claude
  skillsniffer https://github.com/owner/repo/tree/main/skills/pdf
  skillsniffer --format sarif --fail-on medium . > skillsniffer.sarif

Flags:
`

// Run executes the command and returns the exit code.
func Run(args []string, stdout, stderr io.Writer, version string) int {
	if len(args) > 0 {
		switch args[0] {
		case "version", "--version", "-v":
			fmt.Fprintln(stdout, "skillsniffer", version)
			return OK
		case "rules":
			if len(args) > 1 && args[1] == "--markdown" {
				fmt.Fprint(stdout, RulesMarkdown())
				return OK
			}
			listRules(stdout)
			return OK
		case "scan":
			args = args[1:]
		}
	}

	fl := flag.NewFlagSet("skillsniffer", flag.ContinueOnError)
	fl.SetOutput(stderr)
	format := fl.String("format", "text", "output format: text, json or sarif")
	failOn := fl.String("fail-on", "high", "exit with code 1 when a finding is at least this severe (info, low, medium, high, critical, or none)")
	minSev := fl.String("min-severity", "low", "hide findings below this severity")
	noColor := fl.Bool("no-color", false, "disable colors in text output")
	withTests := fl.Bool("include-tests", false, "also report findings in test files and folders (hidden by default)")
	trust := fl.Bool("trust-ignores", false, "honor .skillsnifferignore and skillsniffer:ignore comments; only for code you wrote")
	var excludes multiFlag
	fl.Var(&excludes, "exclude", "skip paths matching this glob, such as 'docs/*' (repeatable)")
	fl.Usage = func() {
		fmt.Fprint(stderr, usage)
		fl.PrintDefaults()
	}
	if err := fl.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return OK
		}
		return Error
	}
	if fl.NArg() == 0 {
		fl.Usage()
		return Error
	}
	floor, err := finding.ParseSeverity(*minSev)
	if err != nil {
		fmt.Fprintln(stderr, "skillsniffer:", err)
		return Error
	}
	fail := finding.Critical + 1
	if *failOn != "none" {
		if fail, err = finding.ParseSeverity(*failOn); err != nil {
			fmt.Fprintln(stderr, "skillsniffer:", err)
			return Error
		}
	}

	all := rules.All()
	var results []scanner.Result
	for _, target := range fl.Args() {
		res, err := scanTarget(target, all, scanner.Options{TrustIgnores: *trust, Exclude: excludes})
		if err != nil {
			fmt.Fprintf(stderr, "skillsniffer: %s: %v\n", target, err)
			return Error
		}
		res.Findings = filter(res.Findings, floor)
		if !*withTests {
			kept := res.Findings[:0]
			for _, f := range res.Findings {
				if scanner.IsTestPath(f.Path) {
					res.HiddenInTests++
					continue
				}
				kept = append(kept, f)
			}
			res.Findings = kept
		}
		results = append(results, res)
	}

	switch *format {
	case "text":
		report.Text(stdout, results, !*noColor && isTerminal(stdout) && os.Getenv("NO_COLOR") == "")
	case "json":
		err = report.JSON(stdout, results, version)
	case "sarif":
		err = report.SARIF(stdout, results, version)
	default:
		fmt.Fprintf(stderr, "skillsniffer: unknown format %q (want text, json or sarif)\n", *format)
		return Error
	}
	if err != nil {
		fmt.Fprintln(stderr, "skillsniffer:", err)
		return Error
	}
	for _, r := range results {
		for _, f := range r.Findings {
			if f.Severity >= fail {
				return Findings
			}
		}
	}
	return OK
}

func scanTarget(target string, all []rules.Rule, opt scanner.Options) (scanner.Result, error) {
	repo, ok := fetch.Parse(target)
	if !ok {
		return scanner.Scan(target, all, opt)
	}
	dir, links, cleanup, err := fetch.Download(repo)
	if err != nil {
		return scanner.Result{}, err
	}
	defer cleanup()
	res, err := scanner.Scan(dir, all, opt)
	if err != nil {
		return res, err
	}
	scanner.AddLinks(&res, links, all)
	res.Target = repo.String()
	return res, nil
}

func filter(fs []finding.Finding, floor finding.Severity) []finding.Finding {
	out := fs[:0]
	for _, f := range fs {
		if f.Severity >= floor {
			out = append(out, f)
		}
	}
	return out
}

func listRules(w io.Writer) {
	for _, r := range rules.All() {
		fmt.Fprintf(w, "%s  %-8s  %s\n", r.ID, strings.ToUpper(r.Severity.String()), r.Title)
	}
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// multiFlag collects a flag given more than once.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// RulesMarkdown renders docs/rules.md.
func RulesMarkdown() string {
	var b strings.Builder
	b.WriteString("# Rules\n\n")
	b.WriteString("This file is generated by `skillsniffer rules --markdown`; do not edit it by hand.\n\n")
	b.WriteString("| ID | Severity | Rule |\n|---|---|---|\n")
	for _, r := range rules.All() {
		fmt.Fprintf(&b, "| [%s](#%s) | %s | %s |\n", r.ID, strings.ToLower(r.ID), r.Severity, r.Title)
	}
	for _, r := range rules.All() {
		fmt.Fprintf(&b, "\n<a id=\"%s\"></a>\n## %s: %s\n\nSeverity: **%s**\n\n%s\n", strings.ToLower(r.ID), r.ID, r.Title, r.Severity, r.Why)
	}
	return b.String()
}
