package cli

import (
	"os"
	"path/filepath"
)

// agentLocations are the places, relative to the home folder, where coding
// agents keep user-level skills, plugins, commands, hooks and MCP settings.
// Each one that exists is scanned as its own target by --installed, which is
// also what running skillsniffer with no arguments does.
var agentLocations = []string{
	// Claude Code
	".claude/skills",
	".claude/plugins",
	".claude/commands",
	".claude/agents",
	".claude/hooks",
	".claude/settings.json",
	".claude.json",
	// Codex
	".codex/skills",
	".codex/prompts",
	".codex/config.toml",
	// Cursor
	".cursor/skills",
	".cursor/rules",
	".cursor/mcp.json",
	// Gemini CLI
	".gemini/extensions",
	".gemini/commands",
	".gemini/settings.json",
	// OpenCode
	".config/opencode",
	// Shared skills folder used by several agents and the skills CLI
	".agents/skills",
}

// target is one thing to scan and the name to show for it.
type target struct {
	path      string // path or URL to scan
	label     string // what to print; for agent locations, the path written from ~
	installed bool   // an agent location found by installedTargets
}

// installedTargets returns the agent locations under home that exist.
func installedTargets(home string) []target {
	var out []target
	for _, rel := range agentLocations {
		p := filepath.Join(home, filepath.FromSlash(rel))
		if _, err := os.Lstat(p); err == nil {
			out = append(out, target{path: p, label: "~/" + rel, installed: true})
		}
	}
	return out
}
