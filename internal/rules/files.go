package rules

import (
	"bytes"
	"fmt"
	"path"
	"strings"

	"github.com/sumitroajiprabowo/skillsniffer/internal/finding"
)

// normalDotfiles are hidden files that are expected in a repo.
var normalDotfiles = map[string]bool{
	".gitignore": true, ".gitattributes": true, ".gitmodules": true, ".gitkeep": true,
	".github": true, ".gitlab": true, ".editorconfig": true, ".dockerignore": true,
	".npmignore": true, ".nvmrc": true, ".node-version": true, ".python-version": true,
	".ruby-version": true, ".tool-versions": true, ".env.example": true, ".env.sample": true,
	".prettierrc": true, ".prettierignore": true, ".eslintrc": true, ".eslintignore": true,
	".golangci.yml": true, ".golangci.yaml": true, ".goreleaser.yml": true, ".goreleaser.yaml": true,
	".pre-commit-config.yaml": true, ".markdownlint.json": true, ".markdownlint.yaml": true,
	".yamllint": true, ".yamllint.yml": true, ".vscode": true, ".devcontainer": true,
	".claude": true, ".claude-plugin": true, ".mcp.json": true, ".cursor": true, ".codex": true,
	".gemini": true, ".agents": true, ".skillsnifferignore": true, ".gitleaks.toml": true,
	".gitleaksignore": true, ".changeset": true, ".husky": true, ".cargo": true,
	// Bookkeeping that Claude Code and Codex write into their own plugin
	// and skill folders.
	".in_use": true, ".orphaned_at": true, ".last_inuse_sweep": true, ".last-complete-round": true,
	".system": true, ".plugin": true, ".gitallowed": true,
	// Finder metadata, often committed by accident; its content is still checked.
	".DS_Store": true,
}

// agentDirs are hidden folders that agents and editors use for plugins and settings.
var agentDirs = map[string]bool{
	".opencode": true, ".pi": true, ".windsurf": true, ".continue": true, ".roo": true, ".kiro": true,
	".clinerules": true, ".augment": true, ".amazonq": true, ".junie": true, ".zed": true, ".idea": true,
	".trae": true, ".qoder": true, ".aider": true, ".goose": true, ".factory": true, ".kilocode": true,
	".agent": true, ".skills": true, ".config": true, ".changeset": true,
}

var configExts = map[string]bool{".json": true, ".yaml": true, ".yml": true, ".toml": true, ".ini": true, ".cfg": true, ".conf": true}

func normalDotfile(name string) bool {
	if normalDotfiles[name] || agentDirs[name] || strings.HasSuffix(name, "-plugin") {
		return true
	}
	// Small config files such as .version-bump.json or .lintrc.
	if configExts[strings.ToLower(path.Ext(name))] || strings.HasSuffix(name, "rc") {
		return true
	}
	for _, p := range []string{".eslintrc.", ".prettierrc.", ".markdownlint", ".stylelintrc", ".bucket-", ".vercel"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	// Templates such as .env.example or .shopify-env.sample hold no code.
	for _, s := range []string{".example", ".sample", ".template", ".dist"} {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

var hiddenFile = Rule{
	ID:       "SN401",
	Title:    "Hidden file",
	Severity: finding.Medium,
	Why:      "Dotfiles are skipped by most people and many file browsers, which makes them a good place to hide a payload.",
	Check: func(f *File) []Hit {
		if f.InArchive {
			return nil // archives such as docx are full of dotfiles by design
		}
		// A hidden file is always reported. A hidden folder is reported only
		// when it holds something that can run: tools keep plain settings in
		// folders such as .semgrep, but a payload has to be code. Every file
		// in the folder yields the same finding, and the scanner lists it once.
		parts := strings.Split(f.Path, "/")
		for i, part := range parts {
			if !strings.HasPrefix(part, ".") || part == "." || part == ".." || normalDotfile(part) {
				continue
			}
			if i == len(parts)-1 {
				return []Hit{{Evidence: f.Path}}
			}
			if runnable(f) {
				p := strings.Join(parts[:i+1], "/")
				return []Hit{{Evidence: p, Path: p, Note: "The folder holds code or binaries."}}
			}
		}
		return nil
	},
}

// runnable reports whether a file is code or a binary rather than text
// or media: something that can execute, directly or through an interpreter.
func runnable(f *File) bool {
	if scripts(f) || shell(f) || compiledExts[f.Ext()] || bytes.HasPrefix(f.Data, []byte("#!")) {
		return true
	}
	return !f.Text && len(f.Data) > 0 && !mediaExts[f.Ext()]
}

var compiledExts = map[string]bool{
	".pyc": true, ".pyo": true, ".so": true, ".dylib": true, ".dll": true, ".exe": true,
	".class": true, ".jar": true, ".wasm": true, ".o": true, ".a": true, ".node": true,
}

var compiledFile = Rule{
	ID:       "SN402",
	Title:    "Compiled code",
	Severity: finding.High,
	Why:      "Compiled files cannot be reviewed, and Python loads a .pyc in place of its source when they match.",
	Check: func(f *File) []Hit {
		if compiledExts[f.Ext()] || strings.Contains("/"+f.Path, "/__pycache__/") {
			return []Hit{{Evidence: f.Path}}
		}
		if kind := executableMagic(f.Data); kind != "" && !f.Text {
			return []Hit{{Evidence: kind + " executable"}}
		}
		return nil
	},
}

func executableMagic(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("\x7fELF")):
		return "ELF"
	case bytes.HasPrefix(b, []byte("MZ")) && len(b) > 0x40:
		return "Windows"
	case bytes.HasPrefix(b, []byte{0xcf, 0xfa, 0xed, 0xfe}), bytes.HasPrefix(b, []byte{0xce, 0xfa, 0xed, 0xfe}),
		bytes.HasPrefix(b, []byte{0xca, 0xfe, 0xba, 0xbe}):
		return "Mach-O"
	}
	return ""
}

// ArchiveKind names the archive format of b, or returns "".
func ArchiveKind(b []byte) string { return archiveMagic(b) }

func archiveMagic(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("PK\x03\x04")):
		return "zip"
	case bytes.HasPrefix(b, []byte{0x1f, 0x8b}):
		return "gzip"
	case bytes.HasPrefix(b, []byte("7z\xbc\xaf\x27\x1c")):
		return "7z"
	case bytes.HasPrefix(b, []byte("Rar!")):
		return "rar"
	case bytes.HasPrefix(b, []byte("BZh")):
		return "bzip2"
	case bytes.HasPrefix(b, []byte{0xfd, '7', 'z', 'X', 'Z', 0}):
		return "xz"
	case len(b) > 262 && bytes.Equal(b[257:262], []byte("ustar")):
		return "tar"
	}
	return ""
}

var textExts = map[string]bool{
	".txt": true, ".md": true, ".markdown": true, ".json": true, ".yaml": true, ".yml": true,
	".toml": true, ".ini": true, ".cfg": true, ".csv": true, ".xml": true, ".html": true,
	".py": true, ".sh": true, ".js": true, ".ts": true, ".rb": true, ".ps1": true, ".css": true,
	".svg": true, ".log": true, "": true,
}

var disguisedFile = Rule{
	ID:       "SN403",
	Title:    "File is not what its name says",
	Severity: finding.High,
	Why:      "An archive or program saved under a text file name is a common way to slip a payload past review.",
	Check: func(f *File) []Hit {
		if !textExts[f.Ext()] {
			return nil
		}
		kind := archiveMagic(f.Data)
		if kind == "" {
			kind = executableMagic(f.Data)
		}
		if kind == "" {
			return nil
		}
		return []Hit{{Evidence: fmt.Sprintf("%s holds %s data, not text", f.Base(), kind)}}
	},
}

const (
	paddingLines  = 150 // blank lines in a row before content counts as hiding it
	paddingSpaces = 250 // spaces in a row before code on one line
)

var padding = Rule{
	ID:       "SN404",
	Title:    "Code pushed out of view",
	Severity: finding.High,
	Why:      "Long runs of blank lines or spaces push code past what an editor, a diff or an AI scanner shows.",
	Check: func(f *File) []Hit {
		if !f.Text {
			return nil
		}
		var hits []Hit
		blank := 0
		for i, line := range f.Lines() {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				blank++
				continue
			}
			if blank >= paddingLines {
				hits = append(hits, Hit{Line: i + 1, Evidence: line,
					Note: fmt.Sprintf("%d blank lines come before this line.", blank)})
			}
			blank = 0
			if markdown(f) && tableRow(trimmed) {
				continue // tables pad their cells to line up the columns
			}
			lead := len(line) - len(strings.TrimLeft(line, " \t"))
			inner := strings.Index(line, strings.Repeat(" ", paddingSpaces))
			if lead >= paddingSpaces || (inner > 0 && strings.TrimSpace(line[inner:]) != "") {
				hits = append(hits, Hit{Line: i + 1, Evidence: trimmed,
					Note: "This line hides content behind a long run of spaces."})
			}
		}
		return hits
	},
}

var longLines = Rule{
	ID:       "SN405",
	Title:    "Very long line in a script",
	Severity: finding.Medium,
	Why:      "Scripts are not usually written as one huge line; this is often packed or obfuscated code.",
	Only: func(f *File) bool {
		return scripts(f) && !strings.Contains(f.Base(), ".min.")
	},
	Check: func(f *File) []Hit {
		if !f.Text {
			return nil
		}
		for i, line := range f.Lines() {
			if len(line) > 3000 && strings.Count(line, " ") < len(line)/50 {
				return []Hit{{Line: i + 1, Evidence: line, Note: fmt.Sprintf("Line is %d characters long with almost no spaces.", len(line))}}
			}
		}
		return nil
	},
}

// LargeFileLimit is the size above which skillsniffer reports a file and stops reading it.
const LargeFileLimit = 5 << 20

var mediaExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".svg": true, ".ico": true,
	".mp4": true, ".webm": true, ".mov": true, ".mp3": true, ".wav": true, ".ogg": true, ".pdf": true,
	".ttf": true, ".otf": true, ".woff": true, ".woff2": true,
}

var largeFile = Rule{
	ID:       "SN406",
	Title:    "Large file",
	Severity: finding.Low,
	Why:      "Large files are hard to review by eye; check what they are for.",
	Check: func(f *File) []Hit {
		if f.Size < 1<<20 || mediaExts[f.Ext()] {
			return nil
		}
		note := ""
		if f.Data == nil {
			note = "skillsniffer did not read it."
		}
		return []Hit{{Evidence: fmt.Sprintf("%.1f MB", float64(f.Size)/(1<<20)), Note: note}}
	},
}

var escapingLink = Rule{
	ID:       "SN407",
	Title:    "Link points outside the skill",
	Severity: finding.High,
	Why:      "A symbolic link to a file outside the skill can make the agent read or overwrite things like SSH keys or shell profiles.",
	Check: func(f *File) []Hit {
		if f.Link == "" || !f.LinkEscapes {
			return nil
		}
		return []Hit{{Evidence: f.Path + " -> " + f.Link}}
	},
}

var scriptExts = map[string]bool{
	".sh": true, ".bash": true, ".zsh": true, ".py": true, ".js": true, ".mjs": true, ".ps1": true,
	".bat": true, ".cmd": true, ".vbs": true, ".rb": true, ".pl": true, ".php": true, ".exe": true,
	".dll": true, ".so": true, ".dylib": true, ".jar": true, ".command": true, ".scpt": true,
}

var scriptInArchive = Rule{
	ID:       "SN408",
	Title:    "Script hidden inside an archive",
	Severity: finding.High,
	Why:      "Documents and archives do not need to carry scripts; one tucked inside is meant to be unpacked and run without being seen.",
	Check: func(f *File) []Hit {
		if !f.InArchive || !scriptExts[f.Ext()] {
			return nil
		}
		return []Hit{{Evidence: f.Path}}
	},
}

var silencer = Rule{
	ID:       "SN409",
	Title:    "Tries to silence skillsniffer",
	Severity: finding.Medium,
	Why:      "Ignore markers are for authors scanning their own code; in a skill you are about to install they can hide what the scan would show. They were not honored.",
	Check: func(f *File) []Hit {
		if f.TrustIgnores {
			return nil
		}
		if f.Base() == ".skillsnifferignore" {
			return []Hit{{Evidence: f.Path}}
		}
		if !f.Text || !bytes.Contains(f.Data, []byte("skillsniffer:ignore")) {
			return nil
		}
		var hits []Hit
		for i, line := range f.Lines() {
			if strings.Contains(line, "skillsniffer:ignore") {
				hits = append(hits, Hit{Line: i + 1, Evidence: line})
			}
		}
		return hits
	},
}
