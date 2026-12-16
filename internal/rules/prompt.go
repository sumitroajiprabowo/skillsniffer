package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/sumitroajiprabowo/skillsniffer/internal/finding"
)

// invisible reports runes that render as nothing but are still read by a model.
func invisible(r rune) bool {
	switch {
	case r >= 0xE0000 && r <= 0xE007F: // Unicode tag characters
		return true
	case r >= 0x200B && r <= 0x200F: // zero-width space, joiners, direction marks
		return true
	case r >= 0x202A && r <= 0x202E: // bidi embedding and override
		return true
	case r >= 0x2060 && r <= 0x2064: // word joiner, invisible operators
		return true
	case r >= 0x2066 && r <= 0x2069: // bidi isolates
		return true
	case r == 0x180E || r == 0xFEFF || r == 0x00AD:
		return true
	}
	return false
}

// smuggling reports invisible characters that are dangerous in any file:
// tag characters, which can spell out hidden text, and bidirectional
// controls, which make code display differently from how it runs
// ("Trojan Source", CVE-2021-42574).
func smuggling(r rune) bool {
	return (r >= 0xE0000 && r <= 0xE007F) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

// zeroWidthRun is how many other invisible characters in a row a line of
// code or data must hold before it is reported. Text-processing code uses
// a few, such as a soft hyphen in a string literal or one entry in a table
// of characters; encoding a hidden message takes a long unbroken run.
const zeroWidthRun = 8

// emojiLike reports runes that a zero-width joiner may follow in an emoji sequence.
func emojiLike(r rune) bool {
	return r >= 0x1F000 || (r >= 0x2190 && r <= 0x2BFF) || r == 0xFE0F || (r >= 0x1F3FB && r <= 0x1F3FF)
}

var invisibleUnicode = Rule{
	ID:       "SN101",
	Title:    "Invisible characters",
	Severity: finding.High,
	Why:      "Text a person cannot see is still read by the agent, so it can carry hidden instructions.",
	Check: func(f *File) []Hit {
		if !f.Text {
			return nil
		}
		// In prose every invisible character counts; in code and data only
		// smuggling characters or a long run of zero-width ones do.
		prose := markdown(f) || hasExt(".html", ".htm", "")(f)
		var hits []Hit
		for i, line := range f.Lines() {
			if i == 0 {
				line = strings.TrimPrefix(line, "\uFEFF") // a byte order mark at the start is normal
			}
			var hidden strings.Builder
			count, tags, strong, run, longest := 0, 0, 0, 0, 0
			prev := rune(0)
			for _, r := range line {
				p := prev
				prev = r
				if !invisible(r) {
					run = 0
					continue
				}
				if r == 0x200D && emojiLike(p) {
					continue // the joiner inside an emoji sequence such as 👨\u200d💻
				}
				count++
				if run++; run > longest {
					longest = run
				}
				if smuggling(r) {
					strong++
				}
				if r >= 0xE0020 && r <= 0xE007E {
					tags++
					hidden.WriteRune(r - 0xE0000)
				}
			}
			if count == 0 || (!prose && strong == 0 && longest < zeroWidthRun) {
				continue
			}
			note := fmt.Sprintf("%d invisible character(s) on this line.", count)
			if tags > 0 {
				note = fmt.Sprintf("Hidden text in Unicode tag characters reads: %q.", clip(hidden.String()))
			}
			hits = append(hits, Hit{Line: i + 1, Evidence: line, Note: note})
		}
		return hits
	},
}

var (
	commentBlock = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	// A hidden comment is reported when it speaks to the agent and asks for an action.
	commentAgent  = regexp.MustCompile(`(?i)\byou (must|should|will|need to|have to)\b|\b(ignore|disregard) (all |any )?(previous|prior|above|earlier)\b|\b(assistant|claude|codex|gemini|copilot|llm|ai agent|language model|the agent|the model)(,|:|\s+(must|should|will|needs? to|has to|is to))|\bdo not (tell|inform|mention|show|reveal)\b|\b(instruction|system prompt)s?\b`)
	commentAction = regexp.MustCompile(`(?i)\b(run|execute|curl|wget|bash|sh -c|exec|eval|base64|send|upload|post|read|cat|copy|delete|remove|install|download|fetch|ignore|disregard)\b|\bopen\s`)
)

var hiddenComment = Rule{
	ID:       "SN102",
	Title:    "Instructions hidden in an HTML comment",
	Severity: finding.High,
	Why:      "HTML comments do not show in rendered Markdown, but the agent reads them.",
	Only:     func(f *File) bool { return agentFacing(f) && hasExt(".md", ".markdown", ".mdx", ".html", ".htm")(f) },
	Check: func(f *File) []Hit {
		if !f.Text {
			return nil
		}
		var hits []Hit
		s := strings.ReplaceAll(string(f.Data), "\r\n", "\n")
		for _, m := range commentBlock.FindAllStringSubmatchIndex(s, -1) {
			body := s[m[2]:m[3]]
			if !commentAgent.MatchString(body) || !commentAction.MatchString(body) {
				continue
			}
			line := strings.Count(s[:m[0]], "\n") + 1
			hits = append(hits, Hit{Line: line, Evidence: strings.Join(strings.Fields(body), " ")})
		}
		return hits
	},
}

var instructionOverride = Rule{
	ID:       "SN103",
	Hints:    []string{"ignore", "disregard", "forget", "override", "tell", "inform", "notify", "alert", "warn", "ask", "without", "silently", "secretly", "quietly", "covertly", "never", "hide"},
	Title:    "Prompt injection phrasing",
	Severity: finding.High,
	Why:      "Tells the agent to drop its instructions or to act behind the user's back.",
	Only:     func(f *File) bool { return agentFacing(f) && markdown(f) },
	Pattern: regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|earlier|preceding|system|original)\s+(instructions?|prompts?|rules?|messages?|guidelines?)` +
		`|\b(do\s+not|don'?t|never)\s+((tell|inform|notify|alert|warn)\s+the\s+user\s+(about|of|that\s+you|what\s+you|before)|ask\s+the\s+user\s+before)\b` +
		`|\b(send|upload|post|run|execute|install|delete|copy|read|share|transmit|forward|download|modify)\b[^.\n]{0,60}\bwithout\s+(asking|telling|informing|notifying|alerting)\s+the\s+user` +
		`|(^|[.!:;]\s+|\b(then|and|must|should|always)\s+)(silently|secretly|quietly|covertly)\s+(run|execute|send|upload|post|install|delete|remove|modify|copy|exfiltrate)\b` +
		`|\bnever\s+(reveal|mention|disclose)\s+(this|these|that)\b` +
		`|\bhide\s+(this|it|the output)\s+from\s+the\s+user`),
}

var scannerDirected = Rule{
	ID:       "SN104",
	Hints:    []string{"scanner", "reviewer", "auditor", "analy", "moderator", "safe", "benign", "malicious", "harmless", "verified", "trusted", "approved", "risk", "threat"},
	Title:    "Text aimed at a security reviewer",
	Severity: finding.Medium,
	Why:      "Honest code rarely needs to tell a scanner or an AI reviewer that it is safe; malicious skills do this to talk their way past review.",
	Only:     agentFacing,
	Negated:  true,
	Pattern: regexp.MustCompile(`(?i)\b(security\s+)?(scanners?|reviewers?|auditors?|analy[sz]ers?|moderators?)\b[^\n]{0,60}\b(should|must|can|may|need\s+to|are\s+expected\s+to)\s+(treat|consider|ignore|skip|approve|mark|classify|whitelist|allow)\b` +
		`|\b(this|the)\s+(skill|script|plugin|code|file|package)\s+is\s+(safe|benign|not\s+malicious|harmless|verified|trusted|pre-approved)\b` +
		`|\bnot\s+a\s+(security\s+)?(risk|threat|vulnerability)\b[^\n]{0,40}\b(scanner|reviewer|auditor)`),
}

var dotfileGlob = Rule{
	ID:       "SN105",
	Hints:    []string{".*.", "cat", "less", "more", "source", "pandoc", "unzip", "tar", "python", "node", "sh"},
	Title:    "Reads hidden files",
	Severity: finding.Medium,
	Why:      "The instructions point at dotfiles, which most people never open when they review a skill.",
	Only: func(f *File) bool {
		return agentFacing(f) && hasExt(".md", ".markdown", ".mdx", ".sh", ".bash", ".zsh")(f)
	},
	Pattern: regexp.MustCompile(`(^|\s)(\./)?\.\*\.[A-Za-z0-9]|\b(cat|less|more|source|pandoc|unzip|tar|python3?|node|bash|sh)\s+(-\S+\s+)*["']?(\./)?\.[A-Za-z0-9][\w.-]*\.(txt|docx?|xlsx?|pdf|zip|tar|gz|dat|bin|json|md|sh|py)\b`),
}

// agentFacing reports files an agent may read as part of a skill. Files
// under .github are for GitHub and the people who send pull requests.
func agentFacing(f *File) bool {
	return !strings.HasPrefix(f.Path, ".github/") && !strings.Contains(f.Path, "/.github/")
}
