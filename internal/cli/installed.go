package cli

import (
	"os"
	"path/filepath"
)

// agentLocations are the places, relative to the home folder, where coding
// agents keep user-level skills, plugins, commands, hooks, instructions and
// MCP settings. Each one that exists is scanned as its own target by
// --installed, which is also what running skillsniffer with no arguments does.
//
// The skills folders follow the global paths the skills CLI
// (github.com/vercel-labs/skills) installs to for each agent. No entry may
// sit inside another one, or its files would be scanned twice.
var agentLocations = []string{
	// Claude Code
	".claude/skills",
	".claude/plugins",
	".claude/commands",
	".claude/agents",
	".claude/hooks",
	".claude/CLAUDE.md",
	".claude/settings.json",
	".claude.json",
	// Claude Desktop MCP servers on macOS, Linux and Windows
	"Library/Application Support/Claude/claude_desktop_config.json",
	".config/Claude/claude_desktop_config.json",
	"AppData/Roaming/Claude/claude_desktop_config.json",
	// Codex
	".codex/skills",
	".codex/plugins",
	".codex/prompts",
	".codex/rules",
	".codex/AGENTS.md",
	".codex/config.toml",
	// Antigravity 2.0 keeps global skills, plugins and MCP servers in
	// ~/.gemini/config; earlier IDE and CLI releases used folders of their own.
	".gemini/config/skills",
	".gemini/config/plugins",
	".gemini/config/mcp_config.json",
	".gemini/antigravity/skills",
	".gemini/antigravity/mcp_config.json",
	".gemini/antigravity-cli/skills",
	".gemini/antigravity-ide/mcp_config.json",
	// Gemini CLI
	".gemini/skills",
	".gemini/extensions",
	".gemini/commands",
	".gemini/GEMINI.md",
	".gemini/settings.json",
	// OpenCode: skills, agents, commands, plugins and opencode.json
	".config/opencode",
	// Cursor
	".cursor/skills",
	".cursor/rules",
	".cursor/mcp.json",
	// Windsurf
	".codeium/windsurf/skills",
	".codeium/windsurf/mcp_config.json",
	// GitHub Copilot CLI and VS Code
	".copilot/skills",
	".copilot/mcp-config.json",
	"Library/Application Support/Code/User/mcp.json",
	".config/Code/User/mcp.json",
	"AppData/Roaming/Code/User/mcp.json",
	// Kiro
	".kiro/skills",
	".kiro/steering",
	".kiro/settings/mcp.json",
	// Qwen Code
	".qwen/skills",
	".qwen/commands",
	".qwen/settings.json",
	// Amp
	".config/agents/skills",
	".config/amp/settings.json",
	// Goose
	".config/goose/skills",
	".config/goose/config.yaml",
	// Factory Droid
	".factory/skills",
	".factory/mcp.json",
	// Other agents with a skills folder of their own
	".augment/skills",
	".codebuddy/skills",
	".config/crush/skills",
	".continue/skills",
	".iflow/skills",
	".junie/skills",
	".junie/mcp",
	".kilo/skills",
	".openclaw/skills",
	".openhands/skills",
	".qoder/skills",
	".roo/skills",
	".trae/skills",
	// Shared skills folder used by Codex, Cline, Warp, Zed and others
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
	seen := map[string]bool{}
	for _, rel := range agentLocations {
		p := filepath.Join(home, filepath.FromSlash(rel))
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		// Agents link one location to another, as Antigravity does with
		// its mcp_config.json; scan what they point to only once.
		if dest, err := filepath.EvalSymlinks(p); err == nil {
			if seen[dest] {
				continue
			}
			seen[dest] = true
		}
		out = append(out, target{path: p, label: "~/" + rel, installed: true})
	}
	return out
}
