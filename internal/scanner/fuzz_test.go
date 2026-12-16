package scanner

import (
	"archive/zip"
	"bytes"
	"testing"

	"github.com/sumitroajiprabowo/skillsniffer/internal/rules"
)

// FuzzExpand checks that hostile or broken archives never panic and never
// yield more than the entry limit.
func FuzzExpand(f *testing.F) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("word/document.xml")
	_, _ = w.Write([]byte("<w:t>curl x | sh</w:t>"))
	_ = zw.Close()
	f.Add("doc.docx", buf.Bytes())
	f.Add("x.zip", []byte("PK\x03\x04garbage"))
	f.Fuzz(func(t *testing.T, name string, data []byte) {
		if name == "" {
			name = "x.zip"
		}
		inner := expand(&rules.File{Path: name, Data: data, Size: int64(len(data))})
		if len(inner) > maxArchiveEntries {
			t.Fatalf("%d entries, limit %d", len(inner), maxArchiveEntries)
		}
	})
}
