---
name: skillsniffer
description: Check an agent skill, plugin, MCP server config or repository for malicious code before it is installed or run, or audit what is already installed. Use when the user asks to install, add or try a skill, plugin, marketplace or MCP server, pastes a GitHub link to one, or asks whether their installed skills and plugins are safe.
---

# Scan skills and plugins with skillsniffer

skillsniffer is an offline scanner for agent skills, plugins and MCP
configuration. It looks for prompt injection, hidden instructions, credential
access, download-and-run commands, persistence, registry overrides and
disguised or compiled files. It does not upload anything and does not use a
model.

## When to run it

- Before installing a skill, plugin, marketplace or MCP server, scan its
  source: a local folder or its GitHub URL.
- When the user asks whether what they have installed is safe, scan the
  installed agent folders.

## Commands

Run it with `npx`, which needs no install:

```bash
# A GitHub repository, or a folder inside one
npx -y skillsniffer@latest https://github.com/OWNER/REPO
npx -y skillsniffer@latest https://github.com/OWNER/REPO/tree/main/skills/NAME

# A local folder
npx -y skillsniffer@latest ./path/to/skill

# Everything installed for Claude Code, Codex, Antigravity, Gemini CLI, OpenCode, Cursor and other agents
npx -y skillsniffer@latest
```

If `skillsniffer` is already on the PATH, call it directly instead of `npx`.

Add `--format json` when you need to read the results programmatically. Each
finding has `rule_id`, `title`, `severity`, `path`, `line` (when the finding is on a line), `evidence` and `why`.

Exit codes: `0` means nothing at or above `--fail-on` (default `high`), `1`
means at least one such finding, `2` means the scan itself failed.

## How to report the result

1. Tell the user how many findings there are by severity, then list every
   critical and high finding with its file, line, evidence and the reason.
2. For a target that is about to be installed and has critical or high
   findings, stop and ask the user whether to continue. Do not install it
   on your own.
3. Medium and low findings are worth a look but are often legitimate, such as
   a plugin that runs `npx` or a documented installer. Say what each one means
   for this target instead of repeating the rule title.
4. "No findings" means none of the checks matched. It is not proof that the
   code is safe; say so, and suggest reading the files that will run.
5. Rule details are at
   https://github.com/sumitroajiprabowo/skillsniffer/blob/main/docs/rules.md.
