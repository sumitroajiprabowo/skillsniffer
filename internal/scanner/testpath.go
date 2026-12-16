package scanner

import "strings"

// testDirs are folder names that conventionally hold tests and fixtures.
var testDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "testdata": true, "fixtures": true,
	"__fixtures__": true, "spec": true, "specs": true, "e2e": true, "testing": true,
}

// IsTestPath reports whether a slash-separated path is a test file or lives
// in a test folder.
//
// Security tools, skillsniffer included, keep malicious samples in their
// tests, so findings there are hidden by default (see the --include-tests
// flag). A file inside an archive is judged by the archive's own path.
func IsTestPath(p string) bool {
	if i := strings.Index(p, "!/"); i >= 0 {
		p = p[:i]
	}
	parts := strings.Split(p, "/")
	for _, d := range parts[:len(parts)-1] {
		if testDirs[strings.ToLower(d)] {
			return true
		}
	}
	name := strings.ToLower(parts[len(parts)-1])
	return strings.Contains(name, "_test.") || strings.Contains(name, ".test.") ||
		strings.Contains(name, ".spec.") || strings.HasPrefix(name, "test_") || name == "conftest.py"
}
