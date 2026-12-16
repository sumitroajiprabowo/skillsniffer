// Package scanner walks a scan target, reads every file and runs the rules
// on it.
//
// A scan has two phases. The walk collects the files to read, honoring the
// skip list, --exclude patterns and, when trusted, .skillsnifferignore. A pool
// of workers then loads each file, runs every rule on it and on any files
// inside it (see expand), and the findings are sorted at the end so output is
// the same from run to run regardless of scheduling.
package scanner

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/sumitroajiprabowo/skillsniffer/internal/finding"
	"github.com/sumitroajiprabowo/skillsniffer/internal/rules"
)

// vcsDirs hold version control metadata and are never entered.
var vcsDirs = map[string]bool{".git": true, ".hg": true, ".svn": true}

// depDirs hold installed dependencies or downloaded tools rather than code
// the skill's author wrote. They are skipped unless Options.IncludeDeps is
// set, and the number skipped is reported so the user knows.
var depDirs = map[string]bool{
	"node_modules": true, "bower_components": true, "site-packages": true,
	"ms-playwright": true, ".tox": true, ".nox": true,
}

// isDepDir reports whether the folder at p, named name, holds installed
// dependencies. Python virtual environments are recognized by their
// pyvenv.cfg file, whatever the folder is called.
func isDepDir(p, name string) bool {
	if depDirs[name] {
		return true
	}
	_, err := os.Lstat(filepath.Join(p, "pyvenv.cfg"))
	return err == nil
}

// Result is the outcome of scanning one target.
type Result struct {
	// Target is what the user asked to scan, as they wrote it, or a
	// normalized GitHub reference for downloaded repositories.
	Target string `json:"target"`
	// Files counts the files that were read, including recorded symlinks.
	Files int `json:"files_scanned"`
	// Findings are sorted by severity, worst first, then by path and line.
	Findings []finding.Finding `json:"findings"`
	// HiddenInTests counts findings dropped because they were in test files.
	// The CLI fills it in; Scan leaves it at zero.
	HiddenInTests int `json:"hidden_in_tests,omitempty"`
	// Unreadable lists files that could not be read, with the reason. The
	// scan continues past them, but the user should know they were skipped.
	Unreadable []string `json:"unreadable,omitempty"`
	// SkippedDeps lists dependency folders, such as node_modules or a
	// Python virtual environment, that were not scanned.
	SkippedDeps []string `json:"skipped_dependency_folders,omitempty"`
}

// Options change what Scan reads.
type Options struct {
	// TrustIgnores honors .skillsnifferignore files and skillsniffer:ignore
	// comments. Leave it off for code you did not write: a malicious skill
	// can ship its own ignore markers (see rule SN409).
	TrustIgnores bool
	// Exclude lists extra glob patterns to skip, in .skillsnifferignore syntax.
	Exclude []string
	// IncludeDeps also scans dependency folders such as node_modules and
	// Python virtual environments, which are skipped by default.
	IncludeDeps bool
	// Workers sets how many files are read and checked in parallel. Zero
	// means one per CPU.
	Workers int
}

// job is one file found by the walk, waiting to be read.
type job struct {
	abs, rel string
	entry    fs.DirEntry
}

// Scan scans root, which may be a directory or a single file. It returns an
// error only when root itself cannot be used; problems with individual
// files are reported in Result.Unreadable.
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
	// A root that is itself a link, such as a skills folder kept in a
	// dotfiles repository, is what the user asked for: scan what it points to.
	if info.Mode()&fs.ModeSymlink != 0 {
		if absRoot, err = filepath.EvalSymlinks(absRoot); err != nil {
			return res, err
		}
		if info, err = os.Stat(absRoot); err != nil {
			return res, err
		}
	}
	// Paths in findings are relative to base: the root folder, or the
	// folder that holds the file when a single file is scanned.
	base := absRoot
	if !info.IsDir() {
		base = filepath.Dir(absRoot)
	}
	ignore := ignoreList(opt.Exclude)
	if opt.TrustIgnores {
		ignore = append(ignore, loadIgnore(base)...)
	}

	var jobs []job
	walkErr := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, err error) error {
		rel, relErr := filepath.Rel(base, p)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		if err != nil {
			if p == absRoot {
				return err
			}
			res.Unreadable = append(res.Unreadable, fmt.Sprintf("%s: %v", rel, unwrapPathError(err)))
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p == absRoot {
				return nil
			}
			if vcsDirs[d.Name()] || ignore.match(rel, true) {
				return filepath.SkipDir
			}
			if !opt.IncludeDeps && isDepDir(p, d.Name()) {
				res.SkippedDeps = append(res.SkippedDeps, rel)
				return filepath.SkipDir
			}
			return nil
		}
		if !ignore.match(rel, false) {
			jobs = append(jobs, job{abs: p, rel: rel, entry: d})
		}
		return nil
	})
	if walkErr != nil {
		return res, walkErr
	}

	findings, unreadable := run(jobs, absRoot, rs, opt)
	res.Files = len(jobs) - len(unreadable)
	res.Findings = append(res.Findings, findings...)
	res.Unreadable = append(res.Unreadable, unreadable...)
	sort.Strings(res.Unreadable)
	Sort(res.Findings)
	res.Findings = dedupe(res.Findings)
	return res, nil
}

// dedupe drops repeated findings from a sorted list. A hidden folder, for
// example, is reported by every file inside it, but listed once.
func dedupe(fs []finding.Finding) []finding.Finding {
	out := fs[:0]
	for i, f := range fs {
		if i > 0 && f == fs[i-1] {
			continue
		}
		out = append(out, f)
	}
	return out
}

// run reads and checks the files in parallel.
func run(jobs []job, absRoot string, rs []rules.Rule, opt Options) ([]finding.Finding, []string) {
	workers := opt.Workers
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	if workers > len(jobs) {
		workers = len(jobs)
	}

	var (
		mu         sync.Mutex
		findings   []finding.Finding
		unreadable []string
		wg         sync.WaitGroup
		queue      = make(chan job)
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range queue {
				f, err := load(j.abs, j.rel, absRoot, j.entry)
				if err != nil {
					mu.Lock()
					unreadable = append(unreadable, fmt.Sprintf("%s: %v", j.rel, unwrapPathError(err)))
					mu.Unlock()
					continue
				}
				f.TrustIgnores = opt.TrustIgnores
				out := rules.Run(f, rs)
				for _, inner := range expand(f) {
					out = append(out, rules.Run(inner, rs)...)
				}
				mu.Lock()
				findings = append(findings, out...)
				mu.Unlock()
			}
		}()
	}
	for _, j := range jobs {
		queue <- j
	}
	close(queue)
	wg.Wait()
	return findings, unreadable
}

// load reads one file into a rules.File. Symbolic links are never followed:
// only their target is recorded, so a link to ~/.ssh is reported, not read.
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
		return f, nil // devices, sockets and pipes have no content to check
	}
	fh, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = fh.Close() }()
	if f.Size > rules.LargeFileLimit {
		// Read only the head: enough to recognize archives and executables
		// without holding a huge file in memory.
		head := make([]byte, 4096)
		n, err := io.ReadFull(fh, head)
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, err
		}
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

// unwrapPathError drops the path from an *fs.PathError, since the caller
// already prints the path in a shorter, relative form.
func unwrapPathError(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// escapes reports whether a link at p that points at target resolves to a
// place outside root.
func escapes(p, target, root string) bool {
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(p), target)
	}
	rel, err := filepath.Rel(root, filepath.Clean(target))
	return err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Sort orders findings by severity (worst first), then by path, line and
// rule ID, which gives a stable order for output and tests.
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

// AddLinks checks symbolic links that were recorded instead of created, as
// happens for downloaded archives (see fetch.Download). Paths and targets
// are slash-separated and relative to the scan root.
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
