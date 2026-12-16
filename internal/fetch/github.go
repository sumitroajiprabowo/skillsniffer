// Package fetch downloads a GitHub repository so it can be scanned
// without cloning it or running anything from it.
package fetch

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Repo names a GitHub repository, an optional ref and an optional folder in it.
type Repo struct {
	Owner, Name, Ref, Dir string
}

func (r Repo) String() string {
	s := "github.com/" + r.Owner + "/" + r.Name
	if r.Ref != "" {
		s += "@" + r.Ref
	}
	if r.Dir != "" {
		s += "/" + r.Dir
	}
	return s
}

var repoURL = regexp.MustCompile(`^(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9-]+)/([A-Za-z0-9._-]+?)(?:\.git)?(?:/(?:tree|blob)/([^/]+)(?:/(.*))?)?/?$`)

// Parse reads a GitHub URL such as https://github.com/owner/repo,
// https://github.com/owner/repo/tree/main/skills/foo or github.com/owner/repo.
// ok is false when s is not a GitHub URL.
func Parse(s string) (Repo, bool) {
	m := repoURL.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return Repo{}, false
	}
	return Repo{Owner: m[1], Name: m[2], Ref: m[3], Dir: strings.Trim(m[4], "/")}, true
}

const (
	maxArchive = 200 << 20 // bytes downloaded
	maxFile    = 50 << 20  // bytes written for one file
	maxFiles   = 20000
)

// BaseURL is where archives come from; tests point it at a local server.
var BaseURL = "https://codeload.github.com"

// Download fetches the repository archive and unpacks it into a new
// temporary directory. It returns the directory to scan and a cleanup func.
// Symbolic links in the archive are recorded, never created, and returned
// as links so the scanner can still report them.
func Download(r Repo) (dir string, links map[string]string, cleanup func(), err error) {
	ref := r.Ref
	if ref == "" {
		ref = "HEAD"
	}
	u := fmt.Sprintf("%s/%s/%s/tar.gz/%s", BaseURL, r.Owner, r.Name, ref)
	client := &http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Get(u)
	if err != nil {
		return "", nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", nil, nil, fmt.Errorf("download %s: %s (is the repository public and the ref right?)", r, resp.Status)
	}
	tmp, err := os.MkdirTemp("", "skillsniffer-*")
	if err != nil {
		return "", nil, nil, err
	}
	cleanup = func() { _ = os.RemoveAll(tmp) }
	links, err = extract(io.LimitReader(resp.Body, maxArchive), tmp)
	if err != nil {
		cleanup()
		return "", nil, nil, err
	}
	// The archive has a single top folder named owner-repo-sha.
	entries, err := os.ReadDir(tmp)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		cleanup()
		return "", nil, nil, errors.New("unexpected archive layout")
	}
	top := entries[0].Name()
	root := filepath.Join(tmp, top)
	trimmed := map[string]string{}
	for p, target := range links {
		trimmed[strings.TrimPrefix(p, top+"/")] = target
	}
	if r.Dir != "" {
		root = filepath.Join(root, filepath.FromSlash(r.Dir))
		if _, err := os.Stat(root); err != nil {
			cleanup()
			return "", nil, nil, fmt.Errorf("folder %q not found in %s", r.Dir, r)
		}
		inDir := map[string]string{}
		for p, target := range trimmed {
			if rest, ok := strings.CutPrefix(p, r.Dir+"/"); ok {
				inDir[rest] = target
			}
		}
		trimmed = inDir
	}
	return root, trimmed, cleanup, nil
}

// extract unpacks a .tar.gz stream into dst. Entries that would land
// outside dst are rejected.
func extract(r io.Reader, dst string) (map[string]string, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	links := map[string]string{}
	count := 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return links, nil
		}
		if err != nil {
			return nil, err
		}
		name := path.Clean(h.Name)
		if path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
			return nil, fmt.Errorf("unsafe path in archive: %q", h.Name)
		}
		if count++; count > maxFiles {
			return nil, fmt.Errorf("archive has more than %d files", maxFiles)
		}
		target := filepath.Join(dst, filepath.FromSlash(name))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return nil, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return nil, err
			}
			// Never executable: nothing from the archive is meant to run.
			f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
			if err != nil {
				return nil, err
			}
			_, err = io.Copy(f, io.LimitReader(tr, maxFile))
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return nil, err
			}
		case tar.TypeSymlink, tar.TypeLink:
			links[name] = h.Linkname
		}
	}
}
