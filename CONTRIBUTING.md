# Contributing

Thank you for helping. Bug reports, false-positive reports and new detection ideas are all welcome.

- **False positive:** use the [false-positive form](https://github.com/sumitroajiprabowo/skillsniffer/issues/new?template=false-positive.yml).
  Include the line that matched, the rule ID and where the file came from.
- **Missed detection:** use the [missed-detection form](https://github.com/sumitroajiprabowo/skillsniffer/issues/new?template=missed-detection.yml)
  with a real or realistic sample. If it is a new way past skillsniffer that is not public yet,
  report it privately instead (see [SECURITY.md](SECURITY.md)).
- **Bug:** use the [bug form](https://github.com/sumitroajiprabowo/skillsniffer/issues/new?template=bug.yml).

## Development

You need Go 1.23 or later. The code uses only the standard library.

```sh
go build ./...                       # build
go test -race ./...                  # unit tests
golangci-lint run                    # lint (configuration in .golangci.yml)
go run . ./path/to/skill             # try it
go run . --trust-ignores .           # scan this repository, as CI does
```

The fuzz tests run for 30 seconds each in CI. To run one longer:

```sh
go test -run='^$' -fuzz='^FuzzRun$' -fuzztime=5m ./internal/rules
```

### Layout

| Path | What is there |
|---|---|
| `main.go` | Entry point and version string |
| `internal/cli` | Flags, choosing targets (including installed agent folders), exit codes |
| `internal/scanner` | Walking a target, reading files in parallel, opening archives |
| `internal/rules` | The rules and the engine that runs them |
| `internal/fetch` | Downloading GitHub URLs safely |
| `internal/report` | Text, JSON and SARIF output |
| `npm` | The npm launcher and the scripts that build and publish the packages |
| `skills`, `.claude-plugin` | The Claude Code plugin and its skill |

## Adding a rule

1. Add the rule to the file in `internal/rules` for its group and list it in `All()` in `rules.go`.
2. Give it the next free ID in its group: 1xx hidden instructions, 2xx data theft, 3xx running
   code, 4xx files, 5xx agent settings, 6xx secrets. IDs are never reused.
3. Write `Why` as one or two plain sentences on what the pattern is used for in an attack. It is
   shown with every finding.
4. Add `Hints`: lowercase strings, one of which every match contains. They let the engine skip
   lines without running the pattern, so they must be correct: a hint that a match can lack
   becomes a way past the rule.
5. Add at least one case that must match and one that must not to `TestRules` in
   `rules_test.go`. Build secret-looking test input from pieces, so that other scanners do not
   flag this repository.
6. Regenerate the reference: `go run . rules --markdown > docs/rules.md`. A test fails when it is
   out of date.
7. Check for false positives on real code. At least run it against
   [anthropics/skills](https://github.com/anthropics/skills) and
   [anthropics/claude-plugins-official](https://github.com/anthropics/claude-plugins-official),
   and say what you found in the pull request.

Rules must be deterministic: no network calls and no model calls.

## Pull requests

- Keep a pull request to one change, with tests.
- Run `gofmt`, `go vet`, `golangci-lint run` and `go test -race ./...` before pushing; CI runs the
  same checks on Linux, macOS and Windows.
- Add a line to the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md) for anything a user
  would notice.

## Releases

Maintainers release by pushing a tag such as `v0.2.0`. The release workflow builds the binaries
with GoReleaser, publishes the GitHub release, the Homebrew cask and the npm packages, and the
moving `v0` tag is updated by hand for the GitHub Action.
