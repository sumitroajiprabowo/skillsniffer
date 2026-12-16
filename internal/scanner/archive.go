package scanner

import (
	"archive/zip"
	"bytes"
	"html"
	"io"
	"regexp"
	"strings"

	"github.com/sumitroajiprabowo/skillsniffer/internal/rules"
)

// Limits that keep a hostile archive (a zip bomb) from exhausting memory.
const (
	maxArchiveEntries = 2000
	maxEntrySize      = 5 << 20
	maxArchiveTotal   = 50 << 20
)

var (
	xmlBreak = regexp.MustCompile(`(?i)</w:p>|</a:p>|<br\s*/?>|</p>|<w:br/>`)
	xmlTag   = regexp.MustCompile(`<[^>]+>`)
)

// expand returns the files inside a zip-based archive (zip, docx, xlsx,
// pptx, jar...), read in memory and never written to disk. Office XML is
// turned into plain text so instructions in the document can be matched.
// Nested archives are not opened.
func expand(f *rules.File) []*rules.File {
	if f.Data == nil || rules.ArchiveKind(f.Data) != "zip" {
		return nil
	}
	zr, err := zip.NewReader(bytes.NewReader(f.Data), int64(len(f.Data)))
	if err != nil {
		return nil
	}
	var out []*rules.File
	var total int64
	for i, e := range zr.File {
		if i >= maxArchiveEntries || total >= maxArchiveTotal {
			break
		}
		if e.FileInfo().IsDir() {
			continue
		}
		rc, err := e.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, maxEntrySize))
		_ = rc.Close()
		if err != nil {
			continue
		}
		total += int64(len(data))
		inner := &rules.File{
			Path:      f.Path + "!/" + strings.TrimPrefix(e.Name, "/"),
			Data:      data,
			Size:      int64(e.UncompressedSize64),
			InArchive: true,
		}
		inner.Text = !rules.IsBinary(data)
		if inner.Text && strings.HasSuffix(strings.ToLower(e.Name), ".xml") && bytes.Contains(data, []byte("<w:t")) {
			inner.Data = []byte(officeText(string(data)))
		}
		out = append(out, inner)
	}
	return out
}

// officeText strips Word XML down to its paragraphs.
func officeText(s string) string {
	s = xmlBreak.ReplaceAllString(s, "\n")
	s = xmlTag.ReplaceAllString(s, "")
	return html.UnescapeString(s)
}
