// Package rules holds the checks skillsniffer runs on every file of a skill,
// plugin or agent config. Every rule is deterministic: no network, no LLM.
package rules

import (
	"bytes"
	"path"
	"regexp"
	"sort"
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
	// Path, when set, reports the finding on this path instead of the
	// file's own, such as the hidden folder that holds the file.
	Path string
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
				loc := find(r.Pattern, line, r.Hints)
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
				hits = append(hits, Hit{Line: i + 1, Evidence: around(line, loc[0], loc[1])})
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
			p := f.Path
			if h.Path != "" {
				p = h.Path
			}
			out = append(out, finding.Finding{
				RuleID:   r.ID,
				Title:    r.Title,
				Severity: r.Severity,
				Path:     p,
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

// around returns the part of a long line near a match at line[start:end],
// so evidence from minified code shows the match rather than the first
// characters of the line. Short lines are returned whole.
func around(line string, start, end int) string {
	if len(line) <= maxEvidence {
		return line
	}
	from := start - 50
	if from < 0 {
		from = 0
	}
	to := end + 100
	if to > len(line) {
		to = len(line)
	}
	// Move the cut points onto rune boundaries.
	for from > 0 && !utf8.RuneStart(line[from]) {
		from--
	}
	for to < len(line) && !utf8.RuneStart(line[to]) {
		to++
	}
	out := line[from:to]
	if from > 0 {
		out = "…" + out
	}
	return out
}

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

// Long lines, such as minified JavaScript, are not searched whole. Go's
// regexp engine is much slower on one huge input than on many small ones,
// so find and findAll search only the text around each place where one of
// the rule's hints occurs: every match contains a hint, and a match that
// reaches at most windowOverlap bytes past its hint on either side is fully
// inside the searched span. Rules match single commands, which are shorter.
const (
	windowSize    = 512
	windowOverlap = 128
)

// spans returns the parts of a long line to search, as [start, end) byte
// offsets in ascending order. With no hints, it covers the whole line in
// overlapping windows.
func spans(line string, hints []string) [][2]int {
	var raw [][2]int
	if hints == nil {
		for start := 0; start < len(line); start += windowSize - windowOverlap {
			raw = append(raw, [2]int{start, min(start+windowSize, len(line))})
		}
	} else {
		low := asciiLower(line)
		for _, h := range hints {
			for from := 0; ; {
				i := strings.Index(low[from:], h)
				if i < 0 {
					break
				}
				p := from + i
				raw = append(raw, [2]int{max(0, p-windowOverlap), min(len(line), p+len(h)+windowOverlap)})
				from = p + len(h)
			}
		}
		sort.Slice(raw, func(i, j int) bool { return raw[i][0] < raw[j][0] })
	}
	// Merge spans that overlap, then cut very long ones back into windows
	// that overlap by windowOverlap.
	var out [][2]int
	for _, r := range raw {
		if n := len(out); n > 0 && r[0] <= out[n-1][1] {
			out[n-1][1] = max(out[n-1][1], r[1])
			continue
		}
		out = append(out, r)
	}
	var cut [][2]int
	for _, r := range out {
		for start := r[0]; ; start += windowSize - windowOverlap {
			end := min(start+windowSize, r[1])
			cut = append(cut, [2]int{start, end})
			if end == r[1] {
				break
			}
		}
	}
	// Move cut points onto rune boundaries.
	for i := range cut {
		for cut[i][0] > 0 && !utf8.RuneStart(line[cut[i][0]]) {
			cut[i][0]--
		}
		for cut[i][1] < len(line) && !utf8.RuneStart(line[cut[i][1]]) {
			cut[i][1]++
		}
	}
	return cut
}

// asciiLower lowercases ASCII letters only, so byte offsets stay the same.
// Hints are ASCII.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// find returns the position of the first match of re in line, like
// FindStringIndex, searching long lines only around hints (see spans).
func find(re *regexp.Regexp, line string, hints []string) []int {
	if len(line) <= 2*windowSize {
		return re.FindStringIndex(line)
	}
	for _, sp := range spans(line, hints) {
		for _, loc := range re.FindAllStringIndex(line[sp[0]:sp[1]], -1) {
			// A span starts in the middle of the line, so a match of "^"
			// at its start is not a real start of line.
			if sp[0] == 0 || loc[0] > 0 {
				return []int{sp[0] + loc[0], sp[0] + loc[1]}
			}
		}
	}
	return nil
}

// findAll returns the submatches of every match of re in line, like
// FindAllStringSubmatch, searching long lines only around hints. A match
// found in two overlapping spans is returned once.
func findAll(re *regexp.Regexp, line string, hints []string) [][]string {
	if len(line) <= 2*windowSize {
		return re.FindAllStringSubmatch(line, -1)
	}
	var out [][]string
	next := 0 // a new match must start at or after this offset
	for _, sp := range spans(line, hints) {
		win := line[sp[0]:sp[1]]
		for _, m := range re.FindAllStringSubmatchIndex(win, -1) {
			if (sp[0] > 0 && m[0] == 0) || sp[0]+m[0] < next {
				continue
			}
			sub := make([]string, len(m)/2)
			for k := range sub {
				if m[2*k] >= 0 {
					sub[k] = win[m[2*k]:m[2*k+1]]
				}
			}
			out = append(out, sub)
			next = sp[0] + m[1]
		}
	}
	return out
}

// lineHas reports whether line i (0-based) contains one of hints, ignoring
// case. It lets a Check skip lines before running a regular expression.
func (f *File) lineHas(i int, hints []string) bool {
	_, low := f.lowered()
	return i < len(low) && hinted(low[i], hints)
}

// tableRow reports whether a trimmed line of Markdown is a table row.
func tableRow(trimmed string) bool {
	return strings.HasPrefix(trimmed, "|")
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
		chatWebhook,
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
