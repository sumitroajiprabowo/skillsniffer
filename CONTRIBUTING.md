# Contributing

Bug reports, false positives and new detection ideas are welcome. For a false positive, include the
line that matched and where it came from. For a new rule, include a real or realistic sample.

## Adding a rule

1. Add the rule to one of the files in `internal/rules` and list it in `All()` in `rules.go`.
2. Give it the next free ID in its group (1xx hidden instructions, 2xx data theft, 3xx running code,
   4xx files, 5xx agent settings, 6xx secrets).
3. Add `Hints`: lower-case strings of which one must appear before the rule runs. They keep scans fast.
4. Add at least one case that must match and one that must not to `TestRules` in `rules_test.go`.
   Build any secret-looking test input from pieces so other scanners do not flag it.
5. Regenerate the docs: `go run . rules --markdown > docs/rules.md`.
6. Run `go test ./...` and `golangci-lint run`.

Rules must be deterministic: no network calls and no model calls.
