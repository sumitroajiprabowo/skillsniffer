package fetch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	cases := []struct {
		in   string
		want Repo
		ok   bool
	}{
		{"https://github.com/anthropics/skills", Repo{Owner: "anthropics", Name: "skills"}, true},
		{"github.com/anthropics/skills.git", Repo{Owner: "anthropics", Name: "skills"}, true},
		{"https://github.com/owner/repo/tree/main/skills/pdf", Repo{Owner: "owner", Name: "repo", Ref: "main", Dir: "skills/pdf"}, true},
		{"https://github.com/owner/repo/tree/v1.2.0", Repo{Owner: "owner", Name: "repo", Ref: "v1.2.0"}, true},
		{"https://github.com/owner/my.repo/", Repo{Owner: "owner", Name: "my.repo"}, true},
		{"./skills", Repo{}, false},
		{"https://gitlab.com/owner/repo", Repo{}, false},
		{"https://github.com/owner", Repo{}, false},
	}
	for _, c := range cases {
		got, ok := Parse(c.in)
		if ok != c.ok || got != c.want {
			t.Errorf("Parse(%q) = %+v, %v; want %+v, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

type entry struct {
	name, body, link string
	typ              byte
}

func tarball(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o755, Size: int64(len(e.body)), Linkname: e.link}
		if e.typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if e.typ == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func serve(t *testing.T, body []byte) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/o/r/tar.gz/") {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	old := BaseURL
	BaseURL = srv.URL
	t.Cleanup(func() { BaseURL = old })
}

func TestDownload(t *testing.T) {
	serve(t, tarball(t, []entry{
		{name: "o-r-abc/", typ: tar.TypeDir},
		{name: "o-r-abc/skills/pdf/SKILL.md", body: "# pdf", typ: tar.TypeReg},
		{name: "o-r-abc/skills/pdf/run.sh", body: "echo hi", typ: tar.TypeReg},
		{name: "o-r-abc/skills/pdf/key", link: "../../../../.ssh/id_rsa", typ: tar.TypeSymlink},
		{name: "o-r-abc/README.md", body: "readme", typ: tar.TypeReg},
	}))
	dir, links, cleanup, err := Download(Repo{Owner: "o", Name: "r", Dir: "skills/pdf"})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := os.Stat(filepath.Join(dir, "SKILL.md")); err != nil {
		t.Fatal("SKILL.md missing:", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "README.md")); err == nil {
		t.Fatal("scan root should be the requested folder")
	}
	info, err := os.Stat(filepath.Join(dir, "run.sh"))
	if err != nil || info.Mode().Perm()&0o111 != 0 {
		t.Fatalf("extracted files must not be executable: %v %v", info.Mode(), err)
	}
	if links["key"] != "../../../../.ssh/id_rsa" {
		t.Fatalf("symlink not recorded relative to the folder: %v", links)
	}
	if _, err := os.Lstat(filepath.Join(dir, "key")); err == nil {
		t.Fatal("symlinks must not be created on disk")
	}
	cleanup()
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("cleanup left files behind")
	}
}

func TestDownloadRejectsTraversal(t *testing.T) {
	serve(t, tarball(t, []entry{
		{name: "o-r-abc/", typ: tar.TypeDir},
		{name: "../../evil.sh", body: "x", typ: tar.TypeReg},
	}))
	if _, _, _, err := Download(Repo{Owner: "o", Name: "r"}); err == nil || !strings.Contains(err.Error(), "unsafe path") {
		t.Fatalf("want unsafe path error, got %v", err)
	}
}

func TestDownloadNotFound(t *testing.T) {
	serve(t, nil)
	if _, _, _, err := Download(Repo{Owner: "x", Name: "y"}); err == nil {
		t.Fatal("want error for missing repo")
	}
}

func TestDownloadMissingFolder(t *testing.T) {
	serve(t, tarball(t, []entry{
		{name: "o-r-abc/", typ: tar.TypeDir},
		{name: "o-r-abc/a.md", body: "x", typ: tar.TypeReg},
	}))
	if _, _, _, err := Download(Repo{Owner: "o", Name: "r", Dir: "nope"}); err == nil {
		t.Fatal("want error for missing folder")
	}
}
