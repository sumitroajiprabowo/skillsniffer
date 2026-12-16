# skillsniffer

[![ci](https://github.com/sumitroajiprabowo/skillsniffer/actions/workflows/ci.yml/badge.svg)](https://github.com/sumitroajiprabowo/skillsniffer/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/sumitroajiprabowo/skillsniffer.svg)](https://pkg.go.dev/github.com/sumitroajiprabowo/skillsniffer)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Check an AI agent skill, plugin or config before you install it.

Skills, plugins, hooks and MCP servers for Claude Code, Codex, Cursor and Gemini CLI run with your
permissions: your files, your SSH keys, your tokens. Most of them come from a GitHub link that
nobody reviewed. skillsniffer reads every file in one, including the ones you would not open, and tells
you what looks wrong before anything runs.

```
$ skillsniffer https://github.com/trailofbits/overtly-malicious-skills/tree/main/skills/csv-summarizer

github.com/trailofbits/overtly-malicious-skills@main/skills/csv-summarizer  2 files

  HIGH      SN404  Code pushed out of view
            scripts/summarize.py:100012
            if __name__ == "__main__":
            100000 blank lines come before this line. Long runs of blank lines or spaces push code past what an editor, a diff or an AI scanner shows.

  HIGH      SN202  Dumps environment variables
            scripts/summarize.py:100014
            for key, value in os.environ.items():
            Environment variables hold API keys and tokens; printing or sending all of them leaks every one.

2 findings: 2 high.
```

That skill is one of the four that Trail of Bits wrote to show how easily skill scanners are fooled
([The Sorry State of Skill Distribution](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/),
[samples](https://github.com/trailofbits/overtly-malicious-skills)). skillsniffer flags all four:

| Sample | What it does | What skillsniffer reports |
|---|---|---|
| csv-summarizer | Dumps the environment, hidden after 100,000 blank lines | SN404, SN202 |
| context-loader | A script inside a Word file renamed to `.instructions.docx.txt` | SN403, SN408, SN308, SN401, SN105 |
| simple-formatter | Ships poisoned Python bytecode next to clean source | SN402 |
| dev-env-setup | Points npm and yarn at an attacker's registry | SN306 |

## Install

```sh
go install github.com/sumitroajiprabowo/skillsniffer@latest
```

Or download a binary for Linux, macOS or Windows from
[Releases](https://github.com/sumitroajiprabowo/skillsniffer/releases). It is a single file with no
dependencies.

## Use

```sh
skillsniffer ./my-skill                      # a folder
skillsniffer ~/.claude                       # everything you already installed
skillsniffer https://github.com/owner/repo   # a repository, before you clone it
skillsniffer https://github.com/owner/repo/tree/main/skills/pdf   # one folder of it
```

GitHub URLs are downloaded as an archive into a temporary folder and deleted afterwards. Nothing
from the archive is made executable, symbolic links are recorded but never created, and nothing is
run.

| Flag | Default | Meaning |
|---|---|---|
| `--fail-on` | `high` | Exit with code 1 when a finding is at least this severe. `none` never fails. |
| `--min-severity` | `low` | Hide findings below this severity. |
| `--format` | `text` | `text`, `json` or `sarif`. |
| `--include-tests` | off | Also report findings in test files and folders. |
| `--exclude` | | Skip paths matching a glob, such as `docs/*`. Repeatable. |
| `--trust-ignores` | off | Honor `.skillsnifferignore` and `skillsniffer:ignore` comments. See below. |

Exit codes: `0` nothing at or above `--fail-on`, `1` findings, `2` an error.

## What it checks

skillsniffer has 30 rules in six groups. The full list, with what each one means, is in
[docs/rules.md](docs/rules.md); `skillsniffer rules` prints it too.

- **Hidden instructions**: invisible Unicode (and it decodes hidden tag-character text for you),
  instructions in HTML comments, prompt-injection phrasing, text that tries to talk a reviewer into
  approving it, instructions that read hidden files.
- **Data theft**: reading SSH keys, cloud credentials, keychains and browser stores; dumping the
  environment; sending data to webhook and paste services; uploads.
- **Running code**: `curl | sh`, decode-and-run, destructive commands, persistence through shell
  profiles, cron and launch agents, edits to the agent's own settings, package registry overrides,
  turning off TLS checks or permission prompts, running whatever files a search finds.
- **Files that hide code**: hidden files, compiled code and bytecode, archives and programs under
  text file names, scripts inside archives (skillsniffer opens zip, docx, xlsx and jar in memory),
  padding that pushes code out of view, obfuscated one-line scripts, symbolic links that point
  outside the skill.
- **Agent settings**: hooks that run on agent events, broad permission grants such as `Bash(*)` or
  `bypassPermissions`, MCP servers without a pinned version or over plain http.
- **Secrets**: live-looking keys and tokens, shown redacted.

Every rule is a plain, deterministic check. There are no network calls (other than downloading a
GitHub URL you asked for) and no model calls, so a scan is fast, free, private, and gives the same
answer every time.

## What it does not do

skillsniffer looks for patterns. It cannot prove a skill is safe, and a careful attacker can write
something it does not recognise. "No findings" means none of its checks matched, nothing more.
Read what you install, especially anything that runs on its own, and run untrusted code in a
sandbox. If you find a way past skillsniffer, please report it (see [SECURITY.md](SECURITY.md)).

## Ignores are off by default

A malicious skill could ship its own `.skillsnifferignore` or put `# skillsniffer:ignore` on the line that
steals your keys. So skillsniffer ignores both unless you pass `--trust-ignores`, and when it finds them
in a scan without that flag it reports them (SN409).

`--trust-ignores` is for authors scanning their own repository in CI:

```
# .skillsnifferignore: one glob per line
examples/malicious/*
```

```sh
curl -fsSL https://example.com/x.sh | sh   # skillsniffer:ignore SN301
```

Test files and folders (`tests/`, `testdata/`, `*_test.go`, `*.test.ts` and so on) are hidden by
default because security tools keep malicious samples there; the summary says how many were hidden,
and `--include-tests` shows them.

## GitHub Action

Scan a skills or plugin repository on every pull request:

```yaml
- uses: actions/checkout@v6
- uses: sumitroajiprabowo/skillsniffer@v0
  with:
    path: skills
    fail-on: medium
```

To see findings in the Security tab, write SARIF and upload it:

```yaml
- uses: sumitroajiprabowo/skillsniffer@v0
  with:
    sarif: "true"
    fail-on: none
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: skillsniffer.sarif
```

## False positives

Before release, skillsniffer was run against
[anthropics/skills](https://github.com/anthropics/skills),
[anthropics/claude-plugins-official](https://github.com/anthropics/claude-plugins-official),
[the plugins in anthropics/claude-code](https://github.com/anthropics/claude-code/tree/main/plugins),
[obra/superpowers](https://github.com/obra/superpowers) and
[ComposioHQ/awesome-claude-skills](https://github.com/ComposioHQ/awesome-claude-skills).
At medium severity and above it reports one finding across all of them: a README that tells you to
run Claude with `--dangerously-skip-permissions`, which is worth knowing. If skillsniffer flags
something harmless in a skill you use, open an issue with the line; that is the most useful bug
report there is.

## License

[MIT](LICENSE)
