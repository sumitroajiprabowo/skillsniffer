// Command skillsniffer checks AI agent skills, plugins and configs for
// hidden instructions, credential theft and other malicious patterns
// before you install them.
package main

import (
	"os"
	"runtime/debug"

	"github.com/sumitroajiprabowo/skillsniffer/internal/cli"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = ""

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr, resolveVersion()))
}

// resolveVersion falls back to the module version for go install builds.
func resolveVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}
