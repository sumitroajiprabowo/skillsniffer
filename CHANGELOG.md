# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-17

### Added

- Running with no arguments now also scans Antigravity (`~/.gemini/config`), Claude Desktop,
  Windsurf, GitHub Copilot, Kiro, Qwen Code, Amp, Goose, Droid and the skills folders of a dozen
  other agents, plus the global instruction files `CLAUDE.md`, `AGENTS.md` and `GEMINI.md`.

### Fixed

- A target that is a link, such as `~/.claude/skills` kept in a dotfiles repository, is followed
  and scanned. Before, only the link itself was reported.
- Agent locations that link to the same file are scanned once.

## [0.1.0]

First release.

- 31 rules in six groups: hidden instructions, data theft, running code, files that hide code,
  agent settings and secrets. See [docs/rules.md](docs/rules.md).
- Scans folders, single files and GitHub URLs, including a branch, tag or subfolder.
- With no arguments, scans the skills, plugins and settings installed for Claude Code, Codex,
  Cursor, Gemini CLI and OpenCode.
- Opens zip-based files (zip, docx, xlsx, pptx, jar) in memory and checks what is inside.
- Text, JSON and SARIF 2.1.0 output; exit codes for CI; a GitHub Action.
- Ignore files and comments are honored only with `--trust-ignores`, and reported otherwise.
- Skips dependency folders and hides findings in test files by default, with flags to include them.
- Distributed through npm (`npx skillsniffer`), Homebrew, `go install` and release binaries.
- A Claude Code plugin with a skill that scans before installing.

This project was briefly published as `skillvet` before its first release and renamed, because
other tools already use that name. Rule IDs changed from `SV` to `SN` with the rename.

[Unreleased]: https://github.com/sumitroajiprabowo/skillsniffer/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/sumitroajiprabowo/skillsniffer/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/sumitroajiprabowo/skillsniffer/releases/tag/v0.1.0
