// Command skillsniffer checks AI agent skills, plugins and MCP configs for
// hidden instructions, credential theft and other malicious patterns before
// you install them.
//
// Usage:
//
//	skillsniffer                              scan what your agents already have installed
//	skillsniffer [scan] [flags] <target>...   scan folders, files or GitHub URLs
//	skillsniffer rules [--markdown]           list the rules
//	skillsniffer version                      print the version
//
// A target is a folder, a file or a GitHub URL, which may name a branch, a
// tag or a subfolder. With no target, skillsniffer scans the skills, plugins
// and settings installed in the home folder for Claude Code, Codex,
// Antigravity, Gemini CLI, OpenCode, Cursor, Windsurf, GitHub Copilot and
// other coding agents.
//
// The exit code is 0 when no finding reaches --fail-on (high by default),
// 1 when one does, and 2 on an error. Run "skillsniffer -h" for every flag,
// and see https://github.com/sumitroajiprabowo/skillsniffer/blob/main/docs/rules.md
// for what each rule checks.
package main

import (
	"os"
	"runtime/debug"

	"github.com/sumitroajiprabowo/skillsniffer/internal/cli"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = ""

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr, resolveVersion()))
}

// resolveVersion falls back to the module version for go install builds.
func resolveVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}
