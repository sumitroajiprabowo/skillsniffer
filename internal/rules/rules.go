// Package rules holds the checks skillsniffer runs on every file of a skill,
// plugin or agent config. Every rule is deterministic: no network, no LLM.
package rules

import (
	"bytes"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/sumitroajiprabowo/skillsniffer/internal/finding"
)

// File is one file handed to the rules.
type File struct {
	Path string // slash-separated, relative to the scan root
	Data []byte // content; nil when the file was too large to read
	Size int64
	Text bool // false when the content looks binary
	// Link is the target of a symbolic link, and LinkEscapes is true when
	// that target lies outside the scan root.
	Link        string
	LinkEscapes bool
	// InArchive is true for files read from inside a zip, docx or similar.
	InArchive bool
	// TrustIgnores makes "skillsniffer:ignore" comments take effect. It is off
	// by default, because a malicious skill could use them to hide itself.
	TrustIgnores bool

	lines []string
	lower string
	lowLn []string
}

// Lines returns the file split into lines, without line endings.
func (f *File) Lines() []string {
	if f.lines == nil && f.Text {
		s := strings.ReplaceAll(string(f.Data), "\r\n", "\n")
		f.lines = strings.Split(s, "\n")
	}
	return f.lines
}

// lowered returns the content and its lines in lower case, for cheap
// keyword checks before running a regular expression.
func (f *File) lowered() (string, []string) {
	if f.lowLn == nil && f.Text {
		f.lower = strings.ToLower(string(f.Data))
		f.lowLn = strings.Split(strings.ReplaceAll(f.lower, "\r\n", "\n"), "\n")
	}
	return f.lower, f.lowLn
}

// Ext returns the lower-case extension, such as ".py".
func (f *File) Ext() string { return strings.ToLower(path.Ext(f.Path)) }

// Base returns the file name.
func (f *File) Base() string { return path.Base(f.Path) }

// Hit is one match of a rule.
type Hit struct {
	Line     int
	Evidence string
	Note     string // optional detail appended to the rule's explanation
}

// Rule is one check.
type Rule struct {
	ID       string
	Title    string
	Severity finding.Severity
	Why      string

	// Pattern rules match each line of text files.
	Pattern *regexp.Regexp
	// Only, when set, limits a rule to the files it returns true for.
	Only func(f *File) bool
	// Check is used instead of Pattern for rules that need more than one line.
	Check func(f *File) []Hit
	// Skip, when set, drops a Pattern match on a line it returns true for.
	Skip func(f *File, line string) bool
	// Negated makes Pattern matches preceded by a negation ("does not
	// prove the code is safe") count as advice in every file, not just prose.
	Negated bool
	// Hints are lower-case strings of which at least one must appear in a
	// file (and, for Pattern rules, in a line) before the rule runs. They
	// only make scanning faster; they never change what a rule finds.
	Hints []string
}

func hinted(s string, hints []string) bool {
	if len(hints) == 0 {
		return true
	}
	for _, h := range hints {
		if strings.Contains(s, h) {
			return true
		}
	}
	return false
}

// Run applies rules to a file and returns the findings.
func Run(f *File, rs []Rule) []finding.Finding {
	var out []finding.Finding
	for _, r := range rs {
		if r.Only != nil && !r.Only(f) {
			continue
		}
		var low []string
		if f.Text && len(r.Hints) > 0 {
			whole, lines := f.lowered()
			if !hinted(whole, r.Hints) {
				continue
			}
			low = lines
		}
		var hits []Hit
		switch {
		case r.Check != nil:
			hits = r.Check(f)
		case r.Pattern != nil && f.Text:
			code, prose := scripts(f), markdown(f)
			for i, line := range f.Lines() {
				if low != nil && i < len(low) && !hinted(low[i], r.Hints) {
					continue
				}
				loc := r.Pattern.FindStringIndex(line)
				if loc == nil {
					continue
				}
				if code && isComment(line) {
					continue // a commented-out line does not run
				}
				if r.Skip != nil && r.Skip(f, line) {
					continue
				}
				if (prose || r.Negated) && warnsAgainst(line[:loc[0]]) {
					continue // "never run curl | sh" is advice, not an instruction
				}
				hits = append(hits, Hit{Line: i + 1, Evidence: line})
			}
		}
		seen := map[Hit]bool{}
		for _, h := range hits {
			if seen[h] || suppressed(f, h.Line, r.ID) {
				continue
			}
			seen[h] = true
			why := r.Why
			if h.Note != "" {
				why = h.Note + " " + why
			}
			out = append(out, finding.Finding{
				RuleID:   r.ID,
				Title:    r.Title,
				Severity: r.Severity,
				Path:     f.Path,
				Line:     h.Line,
				Evidence: clip(h.Evidence),
				Why:      why,
			})
		}
	}
	return out
}

// isComment reports whether a line of code is a comment.
func isComment(line string) bool {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "#!") {
		return false
	}
	for _, p := range []string{"#", "//", "/*", "*", "--", "<!--", "\"\"\"", "'''", "REM ", "rem "} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

var negation = regexp.MustCompile(`(?i)\b(never|don'?t|do not|does not|must not|should not|shouldn'?t|avoid|instead of|rather than|not|no|blocks?|detects?|flags?|refuses?|rejects?|warns?)\b`)

// warnsAgainst reports whether prose before a match negates it, as in
// "never pipe curl into sh". Quoted examples count too.
func warnsAgainst(before string) bool {
	if negation.MatchString(before) {
		return true
	}
	t := strings.TrimRight(before, " ")
	return strings.HasSuffix(t, "\"") || strings.HasSuffix(t, "“") || strings.HasSuffix(t, "'") || strings.HasSuffix(t, "`")
}

// suppressed reports whether the line carries "skillsniffer:ignore", either bare
// or followed by this rule's ID.
func suppressed(f *File, line int, id string) bool {
	if !f.TrustIgnores || line < 1 || !f.Text {
		return false
	}
	lines := f.Lines()
	if line > len(lines) {
		return false
	}
	l := lines[line-1]
	i := strings.Index(l, "skillsniffer:ignore")
	if i < 0 {
		return false
	}
	rest := strings.TrimSpace(l[i+len("skillsniffer:ignore"):])
	if rest == "" || !strings.HasPrefix(rest, "SN") {
		return true
	}
	for _, f := range strings.FieldsFunc(rest, func(r rune) bool { return r == ',' || r == ' ' }) {
		if f == id {
			return true
		}
	}
	return false
}

const maxEvidence = 160

// clip trims evidence and makes control and invisible characters visible.
func clip(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxEvidence {
			b.WriteString("…")
			break
		}
		if invisible(r) || (r < 0x20 && r != '\t') {
			b.WriteString(escapeRune(r))
		} else {
			b.WriteRune(r)
		}
		n++
	}
	return b.String()
}

func escapeRune(r rune) string {
	const hex = "0123456789ABCDEF"
	if r <= 0xFFFF {
		return "\\u" + string([]byte{hex[r>>12&0xF], hex[r>>8&0xF], hex[r>>4&0xF], hex[r&0xF]})
	}
	return "\\U" + string([]byte{hex[r>>28&0xF], hex[r>>24&0xF], hex[r>>20&0xF], hex[r>>16&0xF], hex[r>>12&0xF], hex[r>>8&0xF], hex[r>>4&0xF], hex[r&0xF]})
}

// IsBinary guesses whether data is binary: a NUL byte or invalid UTF-8 near the start.
func IsBinary(data []byte) bool {
	head := data
	if len(head) > 8000 {
		head = head[:8000]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return true
	}
	if utf8.Valid(head) {
		return false
	}
	// The window may have cut a multi-byte rune in half.
	if len(data) > len(head) {
		for cut := 1; cut <= 3 && cut < len(head); cut++ {
			if utf8.Valid(head[:len(head)-cut]) {
				return false
			}
		}
	}
	return true
}

func hasExt(exts ...string) func(*File) bool {
	return func(f *File) bool {
		e := f.Ext()
		for _, x := range exts {
			if e == x {
				return true
			}
		}
		return false
	}
}

var (
	markdown = hasExt(".md", ".markdown", ".mdx", ".txt")
	shell    = hasExt(".sh", ".bash", ".zsh", ".command")
	scripts  = hasExt(".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1", ".php", ".lua", ".go")
)

// All returns every rule, in report order.
func All() []Rule {
	return []Rule{
		// Hidden instructions.
		invisibleUnicode,
		hiddenComment,
		instructionOverride,
		scannerDirected,
		dotfileGlob,
		// Stealing data.
		credentialPaths,
		envDump,
		exfilSinks,
		sendData,
		// Running code.
		pipeToShell,
		decodeAndRun,
		destructive,
		persistence,
		agentConfigTamper,
		registryOverride,
		weakenSecurity,
		runFound,
		// Files that hide code.
		hiddenFile,
		compiledFile,
		disguisedFile,
		padding,
		longLines,
		largeFile,
		escapingLink,
		scriptInArchive,
		silencer,
		// Agent settings.
		hooks,
		broadPermissions,
		mcpServers,
		// Secrets.
		secrets,
	}
}

// ByID returns the rule with this ID.
func ByID(id string) (Rule, bool) {
	for _, r := range All() {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}
