package scanner

import (
	"os"
	"path"
	"path/filepath"
	"strings"
)

// IgnoreFile is the name of the per-repository ignore file. It is read only
// when Options.TrustIgnores is set.
const IgnoreFile = ".skillsnifferignore"

// ignoreList holds glob patterns in .skillsnifferignore syntax:
//
//   - one pattern per line, matched with path.Match against the
//     slash-separated path relative to the scan root;
//   - a pattern without a slash also matches the base name in any folder;
//   - a pattern ending in "/" matches folders only, and skips everything in them;
//   - blank lines and lines starting with "#" are ignored.
type ignoreList []string

// loadIgnore reads the ignore file in root. A missing or unreadable file
// yields an empty list.
func loadIgnore(root string) ignoreList {
	data, err := os.ReadFile(filepath.Join(root, IgnoreFile))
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

// match reports whether rel, a file or folder path relative to the scan
// root, is covered by any pattern.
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
