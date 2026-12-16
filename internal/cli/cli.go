// Package cli implements the skillsniffer command line: argument parsing,
// choosing what to scan, filtering findings and picking the exit code.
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

// Exit codes. They are part of the public interface: CI pipelines and the
// GitHub Action rely on them.
const (
	OK       = 0 // nothing at or above --fail-on
	Findings = 1 // at least one finding at or above --fail-on
	Error    = 2 // bad arguments, or a target that could not be scanned
)

const usage = `skillsniffer checks AI agent skills, plugins and configs before you install them.

Usage:
  skillsniffer                              scan what your agents already have installed
  skillsniffer [scan] [flags] <target>...   scan folders, files or GitHub URLs
  skillsniffer rules [--markdown]           list the rules
  skillsniffer version                      print the version

Examples:
  skillsniffer
  skillsniffer ./my-skill
  skillsniffer https://github.com/owner/repo/tree/main/skills/pdf
  skillsniffer --format sarif --fail-on medium . > skillsniffer.sarif

Flags:
`

// homeDir is replaced in tests.
var homeDir = os.UserHomeDir

// Run executes the command line in args (without the program name) and
// returns the process exit code.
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
	failOn := fl.String("fail-on", "high", "exit with code 1 when a finding is at least this severe: info, low, medium, high, critical, or none")
	minSev := fl.String("min-severity", "low", "hide findings below this severity")
	noColor := fl.Bool("no-color", false, "disable colors in text output (NO_COLOR is also honored)")
	withTests := fl.Bool("include-tests", false, "also report findings in test files and folders, which are hidden by default")
	trust := fl.Bool("trust-ignores", false, "honor .skillsnifferignore and skillsniffer:ignore comments; use only on code you wrote")
	withDeps := fl.Bool("include-deps", false, "also scan dependency folders such as node_modules and Python virtual environments")
	installed := fl.Bool("installed", false, "scan the skills, plugins and settings your agents have installed (the default with no targets)")
	var excludes multiFlag
	fl.Var(&excludes, "exclude", "skip paths matching this glob, such as 'docs/*'; repeatable")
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

	switch *format {
	case "text", "json", "sarif":
	default:
		fmt.Fprintf(stderr, "skillsniffer: unknown format %q (want text, json or sarif)\n", *format)
		return Error
	}
	floor, err := finding.ParseSeverity(*minSev)
	if err != nil {
		fmt.Fprintln(stderr, "skillsniffer:", err)
		return Error
	}
	fail := finding.Critical + 1 // above every severity: never fail
	if *failOn != "none" {
		if fail, err = finding.ParseSeverity(*failOn); err != nil {
			fmt.Fprintln(stderr, "skillsniffer:", err)
			return Error
		}
	}

	var targets []target
	if *installed || fl.NArg() == 0 {
		home, err := homeDir()
		if err != nil {
			fmt.Fprintln(stderr, "skillsniffer: cannot find your home folder:", err)
			return Error
		}
		targets = installedTargets(home)
		if len(targets) == 0 {
			fmt.Fprintln(stderr, "skillsniffer: no agent skills, plugins or settings found in your home folder; pass a path or a GitHub URL to scan")
			return OK
		}
	}
	for _, a := range fl.Args() {
		targets = append(targets, target{path: a, label: a})
	}

	all := rules.All()
	var results []scanner.Result
	for _, t := range targets {
		opt := scanner.Options{TrustIgnores: *trust, Exclude: excludes, IncludeDeps: *withDeps}
		if t.installed {
			// Deleted skills wait in .trash until the agent purges them, and
			// __pycache__ holds bytecode that Python wrote on this machine
			// while running an installed skill.
			opt.Exclude = append(append([]string(nil), excludes...), ".trash/", "__pycache__/")
		}
		res, err := scanTarget(t.path, all, opt)
		if err != nil {
			fmt.Fprintf(stderr, "skillsniffer: %s: %v\n", t.label, err)
			return Error
		}
		if t.label != t.path {
			res.Target = t.label
		}
		res.Findings = filter(res.Findings, floor)
		if !*withTests {
			res.Findings, res.HiddenInTests = dropTests(res.Findings)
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

// scanTarget scans a local path, or downloads and scans a GitHub URL.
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

// filter keeps findings at or above floor.
func filter(fs []finding.Finding, floor finding.Severity) []finding.Finding {
	out := fs[:0]
	for _, f := range fs {
		if f.Severity >= floor {
			out = append(out, f)
		}
	}
	return out
}

// dropTests removes findings in test files and returns how many it removed.
func dropTests(fs []finding.Finding) ([]finding.Finding, int) {
	out := fs[:0]
	hidden := 0
	for _, f := range fs {
		if scanner.IsTestPath(f.Path) {
			hidden++
			continue
		}
		out = append(out, f)
	}
	return out, hidden
}

func listRules(w io.Writer) {
	for _, r := range rules.All() {
		fmt.Fprintf(w, "%s  %-8s  %s\n", r.ID, strings.ToUpper(r.Severity.String()), r.Title)
	}
}

// isTerminal reports whether w is a character device, so colors are only
// written to an interactive terminal and never into files or pipes.
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// multiFlag collects a flag that may be given more than once.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }
