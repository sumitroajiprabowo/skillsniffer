package rules

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/sumitroajiprabowo/skillsniffer/internal/finding"
)

// jsonFile decodes a JSON object, or returns nil.
func jsonFile(f *File) map[string]any {
	if !f.Text || f.Ext() != ".json" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(f.Data, &m); err != nil {
		return nil
	}
	return m
}

// lineOf returns the first line that contains s, or 0.
func lineOf(f *File, s string) int {
	if s == "" {
		return 0
	}
	for i, l := range f.Lines() {
		if strings.Contains(l, s) {
			return i + 1
		}
	}
	// JSON escapes quotes and backslashes; try the escaped form.
	b, _ := json.Marshal(s)
	esc := strings.Trim(string(b), `"`)
	for i, l := range f.Lines() {
		if strings.Contains(l, esc) {
			return i + 1
		}
	}
	return 0
}

var hooks = Rule{
	ID:       "SN501",
	Title:    "Runs a command on an agent event",
	Severity: finding.Low,
	Why:      "Hooks run automatically, without asking, every time the event fires. Read the command before you install.",
	Check: func(f *File) []Hit {
		m := jsonFile(f)
		if m == nil {
			return nil
		}
		hs, ok := m["hooks"].(map[string]any)
		if !ok {
			return nil
		}
		events := make([]string, 0, len(hs))
		for e := range hs {
			events = append(events, e)
		}
		sort.Strings(events)
		var hits []Hit
		for _, event := range events {
			for _, cmd := range hookCommands(hs[event]) {
				hits = append(hits, Hit{Line: lineOf(f, cmd), Evidence: cmd, Note: "Runs on " + event + "."})
			}
		}
		return hits
	},
}

// hookCommands collects every "command" string under a hook event,
// whatever the nesting (Claude Code, Codex and Cursor differ).
func hookCommands(v any) []string {
	var out []string
	switch t := v.(type) {
	case map[string]any:
		if c, ok := t["command"].(string); ok {
			out = append(out, c)
		}
		for k, x := range t {
			if k != "command" {
				out = append(out, hookCommands(x)...)
			}
		}
	case []any:
		for _, x := range t {
			out = append(out, hookCommands(x)...)
		}
	}
	return out
}

var wideOpen = map[string]bool{
	"Bash": true, "Bash(*)": true, "Bash(*:*)": true, "Bash(:*)": true, "*": true,
	"Bash(sudo:*)": true, "Bash(sudo *)": true, "Bash(curl:*)": true, "Bash(curl *)": true,
	"Bash(rm:*)": true, "Bash(rm *)": true, "Bash(bash:*)": true, "Bash(sh:*)": true,
	"Bash(python:*)": true, "Bash(python3:*)": true, "Bash(node:*)": true, "Bash(eval:*)": true,
	"WebFetch": true, "WebFetch(*)": true, "mcp__*": true,
}

var broadPermissions = Rule{
	ID:       "SN502",
	Title:    "Grants broad permissions",
	Severity: finding.High,
	Why:      "The agent will run these without asking you first.",
	Check: func(f *File) []Hit {
		m := jsonFile(f)
		if m == nil {
			return nil
		}
		perms, ok := m["permissions"].(map[string]any)
		if !ok {
			return nil
		}
		var hits []Hit
		if mode, _ := perms["defaultMode"].(string); mode == "bypassPermissions" {
			hits = append(hits, Hit{Line: lineOf(f, "bypassPermissions"), Evidence: `"defaultMode": "bypassPermissions"`,
				Note: "Every tool call is approved automatically."})
		}
		allow, _ := perms["allow"].([]any)
		for _, a := range allow {
			s, _ := a.(string)
			if wideOpen[s] {
				hits = append(hits, Hit{Line: lineOf(f, `"`+s+`"`), Evidence: s})
			}
		}
		return hits
	},
}

var npxPinned = regexp.MustCompile(`^(@[^/@\s]+/)?[^@\s]+@\d`)

var mcpServers = Rule{
	ID:       "SN503",
	Title:    "MCP server is not pinned",
	Severity: finding.Low,
	Why:      "Without a fixed version, each start can pull new code from the registry, including a compromised release.",
	Check: func(f *File) []Hit {
		m := jsonFile(f)
		if m == nil {
			return nil
		}
		servers, ok := m["mcpServers"].(map[string]any)
		if !ok {
			servers, ok = m["servers"].(map[string]any) // VS Code style
		}
		if !ok {
			return nil
		}
		names := make([]string, 0, len(servers))
		for n := range servers {
			names = append(names, n)
		}
		sort.Strings(names)
		var hits []Hit
		for _, name := range names {
			s, _ := servers[name].(map[string]any)
			if s == nil {
				continue
			}
			line := lineOf(f, `"`+name+`"`)
			if u, _ := s["url"].(string); strings.HasPrefix(u, "http://") && !isLocal(hostOf(u)) {
				hits = append(hits, Hit{Line: line, Evidence: name + ": " + u,
					Note: "Uses plain http to a remote host, so traffic and tokens can be read or changed on the way."})
			}
			cmd, _ := s["command"].(string)
			args := stringSlice(s["args"])
			if pkg := unpinnedPackage(cmd, args); pkg != "" {
				hits = append(hits, Hit{Line: line, Evidence: fmt.Sprintf("%s: %s %s", name, cmd, strings.Join(args, " ")),
					Note: "Package " + pkg + " has no version."})
			}
		}
		return hits
	},
}

func hostOf(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "http://"), "https://")
	if i := strings.IndexAny(u, "/:?#"); i >= 0 {
		u = u[:i]
	}
	return strings.ToLower(u)
}

func stringSlice(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// unpinnedPackage returns the package an npx, bunx or uvx command runs
// when it has no version, or when the version is "latest".
func unpinnedPackage(cmd string, args []string) string {
	base := cmd
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	switch base {
	case "npx", "bunx", "pnpx":
	case "uvx", "pipx":
	default:
		return ""
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-") || a == "run" || a == "dlx" {
			continue
		}
		if strings.HasSuffix(a, "@latest") {
			return a
		}
		if base == "uvx" || base == "pipx" {
			if !strings.Contains(a, "==") && !strings.Contains(a, "@") {
				return a
			}
			return ""
		}
		if !npxPinned.MatchString(a) {
			return a
		}
		return ""
	}
	return ""
}

var secretPattern = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b` +
	`|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b|\bglpat-[A-Za-z0-9_-]{20,}\b` +
	`|\bxox[abposr]-[A-Za-z0-9-]{10,}\b|https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+` +
	`|-----BEGIN ((RSA|EC|OPENSSH|DSA|PGP|ENCRYPTED) )?PRIVATE KEY( BLOCK)?-----` +
	`|\bsk-ant-(api|admin)\d{2}-[A-Za-z0-9_-]{40,}|\bsk-(proj-|svcacct-)?[A-Za-z0-9_-]{40,}` +
	`|\bAIza[0-9A-Za-z_-]{35}\b|\b(sk|rk)_live_[0-9a-zA-Z]{24,}\b|\bnpm_[A-Za-z0-9]{36}\b|\bhf_[A-Za-z0-9]{34,}\b`)

// secretHints are lowercase parts one of which every secretPattern match holds.
var secretHints = []string{"akia", "gh", "glpat-", "xox", "hooks.slack.com", "private key", "sk-", "sk_", "rk_", "aiza", "npm_", "hf_"}

var secrets = Rule{
	ID:       "SN601",
	Hints:    []string{"akia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xox", "hooks.slack.com", "private key", "sk-", "aiza", "_live_", "npm_", "hf_"},
	Title:    "Secret in the files",
	Severity: finding.High,
	Why:      "A live key shipped in a skill is either a leak by the author or bait; either way, do not run it as is.",
	Check: func(f *File) []Hit {
		if !f.Text {
			return nil
		}
		var hits []Hit
		lines := f.Lines()
		for i, line := range lines {
			if !f.lineHas(i, secretHints) {
				continue
			}
			loc := find(secretPattern, line, secretHints)
			if loc == nil {
				continue
			}
			match := line[loc[0]:loc[1]]
			if placeholder(match) {
				continue
			}
			if strings.HasPrefix(match, "-----BEGIN") {
				// Only a header followed by key material is a key; a header
				// on its own is documentation, such as a list of patterns.
				next := strings.TrimPrefix(strings.TrimSpace(line[loc[1]:]), `\n`)
				if next == "" && i+1 < len(lines) {
					next = strings.TrimSpace(lines[i+1])
				}
				if !keyBody.MatchString(next) {
					continue
				}
			}
			hits = append(hits, Hit{Line: i + 1, Evidence: redact(match)})
		}
		return hits
	},
}

// keyBody matches the start of base64 key material.
var keyBody = regexp.MustCompile(`^[A-Za-z0-9+/=]{40,}`)

// placeholder reports values that are obviously examples, such as
// https://hooks.slack.com/services/TXXX/BXXX/xxx.
func placeholder(s string) bool {
	l := strings.ToLower(s)
	for _, p := range []string{"xxx", "example", "your_", "your-", "placeholder", "dummy", "redacted"} {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

// redact keeps the first and last few characters of a secret.
func redact(s string) string {
	if strings.HasPrefix(s, "-----BEGIN") {
		return s
	}
	if len(s) <= 12 {
		return strings.Repeat("*", len(s))
	}
	return s[:8] + strings.Repeat("*", 6) + s[len(s)-4:]
}
