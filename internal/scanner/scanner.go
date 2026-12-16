// Package scanner walks a directory and runs every rule on every file.
package scanner

import (
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/sumitroajiprabowo/skillsniffer/internal/finding"
	"github.com/sumitroajiprabowo/skillsniffer/internal/rules"
)

// skipDirs are never entered.
var skipDirs = map[string]bool{".git": true, "node_modules": true, ".hg": true, ".svn": true}

// Result is the outcome of scanning one target.
type Result struct {
	Target   string            `json:"target"`
	Files    int               `json:"files_scanned"`
	Findings []finding.Finding `json:"findings"`
	// HiddenInTests counts findings left out because they were in test files.
	HiddenInTests int `json:"hidden_in_tests,omitempty"`
}

var testDirs = map[string]bool{
	"test": true, "tests": true, "__tests__": true, "testdata": true, "fixtures": true,
	"__fixtures__": true, "spec": true, "specs": true, "e2e": true, "testing": true,
}

// IsTestPath reports whether a slash-separated path is a test file or
// lives in a test folder. Security tools keep malicious samples there.
func IsTestPath(p string) bool {
	if i := strings.Index(p, "!/"); i >= 0 {
		p = p[:i] // judge files inside an archive by the archive
	}
	parts := strings.Split(p, "/")
	for _, d := range parts[:len(parts)-1] {
		if testDirs[strings.ToLower(d)] {
			return true
		}
	}
	name := strings.ToLower(parts[len(parts)-1])
	return strings.Contains(name, "_test.") || strings.Contains(name, ".test.") || strings.Contains(name, ".spec.") ||
		strings.HasPrefix(name, "test_") || name == "conftest.py"
}

// Options change what Scan reads.
type Options struct {
	// TrustIgnores honors .skillsnifferignore and "skillsniffer:ignore" comments.
	// Use it only for code you wrote; see SN409.
	TrustIgnores bool
	// Exclude lists extra glob patterns to skip, in .skillsnifferignore syntax.
	Exclude []string
}

// Scan scans root, which may be a directory or a single file.
func Scan(root string, rs []rules.Rule, opt Options) (Result, error) {
	res := Result{Target: root, Findings: []finding.Finding{}}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return res, err
	}
	info, err := os.Lstat(absRoot)
	if err != nil {
		return res, err
	}
	base := absRoot
	if !info.IsDir() {
		base = filepath.Dir(absRoot)
	}
	ignore := ignoreList(opt.Exclude)
	if opt.TrustIgnores {
		ignore = append(ignore, loadIgnore(base)...)
	}
	err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(base, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != absRoot && (skipDirs[d.Name()] || ignore.match(filepath.ToSlash(rel), true)) {
				return filepath.SkipDir
			}
			return nil
		}
		if ignore.match(filepath.ToSlash(rel), false) {
			return nil
		}
		f, err := load(p, filepath.ToSlash(rel), absRoot, d)
		if err != nil {
			return err
		}
		f.TrustIgnores = opt.TrustIgnores
		res.Files++
		res.Findings = append(res.Findings, rules.Run(f, rs)...)
		for _, inner := range expand(f) {
			res.Findings = append(res.Findings, rules.Run(inner, rs)...)
		}
		return nil
	})
	Sort(res.Findings)
	return res, err
}

func load(p, rel, root string, d fs.DirEntry) (*rules.File, error) {
	f := &rules.File{Path: rel}
	if d.Type()&fs.ModeSymlink != 0 {
		target, err := os.Readlink(p)
		if err != nil {
			return nil, err
		}
		f.Link = target
		f.LinkEscapes = escapes(p, target, root)
		return f, nil
	}
	info, err := d.Info()
	if err != nil {
		return nil, err
	}
	f.Size = info.Size()
	if !info.Mode().IsRegular() {
		return f, nil
	}
	fh, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	if f.Size > rules.LargeFileLimit {
		// Read only the head, enough to recognise archives and executables.
		head := make([]byte, 4096)
		n, _ := io.ReadFull(fh, head)
		f.Data = head[:n]
		return f, nil
	}
	f.Data, err = io.ReadAll(fh)
	if err != nil {
		return nil, err
	}
	f.Text = !rules.IsBinary(f.Data)
	return f, nil
}

// escapes reports whether a link at p pointing at target leaves root.
func escapes(p, target, root string) bool {
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(p), target)
	}
	rel, err := filepath.Rel(root, filepath.Clean(target))
	return err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Sort orders findings by severity (worst first), then path and line.
func Sort(fs []finding.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})
}

// AddLinks reports symbolic links that were recorded instead of created,
// such as those in a downloaded archive. Paths are relative to the root.
func AddLinks(res *Result, links map[string]string, rs []rules.Rule) {
	for p, target := range links {
		joined := path.Clean(path.Join(path.Dir(p), target))
		f := &rules.File{
			Path:        p,
			Link:        target,
			LinkEscapes: path.IsAbs(target) || joined == ".." || strings.HasPrefix(joined, "../"),
		}
		res.Files++
		res.Findings = append(res.Findings, rules.Run(f, rs)...)
	}
	Sort(res.Findings)
}

// ignoreList holds the patterns of a .skillsnifferignore file: one glob per
// line, matched against slash-separated paths relative to the scan root.
// A pattern ending in "/" matches a folder; "#" starts a comment.
type ignoreList []string

func loadIgnore(root string) ignoreList {
	data, err := os.ReadFile(filepath.Join(root, ".skillsnifferignore"))
	if err != nil {
		return nil
	}
	var list ignoreList
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			list = append(list, strings.TrimPrefix(line, "/"))
		}
	}
	return list
}

func (l ignoreList) match(rel string, dir bool) bool {
	for _, pat := range l {
		if strings.HasSuffix(pat, "/") {
			if !dir {
				continue
			}
			pat = strings.TrimSuffix(pat, "/")
		}
		if ok, _ := path.Match(pat, rel); ok {
			return true
		}
		if !strings.Contains(pat, "/") {
			if ok, _ := path.Match(pat, path.Base(rel)); ok {
				return true
			}
		}
	}
	return false
}
