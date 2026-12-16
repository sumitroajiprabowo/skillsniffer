package rules

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/sumitroajiprabowo/skillsniffer/internal/finding"
)

var (
	homePath   = regexp.MustCompile(`(?i)(~|\$HOME|\$\{HOME\}|%USERPROFILE%)[/\\]`)
	readVerb   = regexp.MustCompile(`(?i)\b(read|cat|open|copy|cp|send|upload|post|include|print|attach|paste|base64|curl|scp|rsync|zip|tar)\b`)
	markdownLn = regexp.MustCompile(`^\s*([-*+]|\d+\.|>|\|)`)
	// existsTest is a shell test that a file exists, such as
	// [ -f "$HOME/.ssh/id_ed25519" ], which looks at a path without reading it.
	existsTest = regexp.MustCompile(`(\[\[?|\btest)\s+(!\s+)?-[efsdL]\s`)
)

// proseMention drops credential paths that prose only names, such as a
// deny list in documentation, and keeps instructions to read or send them.
// It is used only when the line looks like Markdown text.
func proseMention(f *File, line string) bool {
	if !markdown(f) {
		return false
	}
	if !markdownLn.MatchString(line) && !strings.Contains(line, "Read(") {
		return false
	}
	return !homePath.MatchString(line) || !readVerb.MatchString(line)
}

var credentialPaths = Rule{
	ID:       "SN201",
	Hints:    []string{".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", "gcloud", ".config", "netrc", "git-credentials", "pgpass", "password", "keychain", "login data", "cookies", "logins.json", "key4.db", "local state", "wallet", ".electrum"},
	Title:    "Touches credentials",
	Severity: finding.High,
	Why:      "SSH keys, cloud credentials and keychains are the first thing a malicious skill goes after.",
	Skip: func(f *File, line string) bool {
		return proseMention(f, line) || printedOnly.MatchString(line) ||
			(existsTest.MatchString(line) && !readVerb.MatchString(line))
	},
	Pattern: regexp.MustCompile(`(?i)((^|[^=\w])~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE|homedir\(\)|UserHomeDir\(\)|expanduser\(\s*["']~|Path\.home\(\))[^\n]{0,40}(/|\\)\.(ssh|aws|gnupg|kube|docker|azure|config[/\\]gcloud|config[/\\]gh|netrc|git-credentials|pgpass)\b` +
		`|\.ssh[/\\]id_(rsa|ed25519|ecdsa|dsa)\b|\.aws[/\\]credentials\b` +
		`|\bsecurity\s+(find|dump)-(generic|internet)-password\b|\bdump-keychain\b` +
		`|(Chrome|Chromium|BraveSoftware|Edge|Firefox)[/\\][^\n]{0,80}[/\\](Login Data|Cookies|logins\.json|key4\.db|Local State)\b` +
		`|\bwallet\.dat\b|\.electrum[/\\]wallets`),
}

var (
	// envWhole matches code that takes the whole environment, not one variable.
	envWhole = regexp.MustCompile(`os\.environ\.(items|keys|values|copy)\(\)|(dict|str|repr|print|json\.dumps?|pformat)\(\s*os\.environ\s*[,)]|\{\s*\*\*os\.environ|\bin\s+os\.environ\s*:` +
		`|JSON\.stringify\(\s*process\.env\b|Object\.(entries|keys|values)\(\s*process\.env\s*\)|\.\.\.process\.env\b|\bin\s+process\.env\b` +
		`|\bos\.Environ\(\)|(?i)\bGet-ChildItem\s+env:|\bENV\.to_h\b|\bENV\.each\b`)
	// envShell is a shell command that prints the environment into a pipe or a file.
	envShell = regexp.MustCompile("(^\\s*|[;&|]\\s*|\\$\\(\\s*|`\\s*)(printenv|env|export\\s+-p|set)\\s*(\\||>)")
	// envLoop is a loop over every variable, whose body is on the next lines.
	envLoop = regexp.MustCompile(`\bfor\b[^\n;{}]{0,40}\b(in|of)\s+(Object\.(entries|keys)\(\s*)?(os\.environ|process\.env)\b|\bENV\.each\b|os\.Environ\(\)\s*\{`)
	// envOut is where a dump of the environment becomes a leak.
	envOut = regexp.MustCompile(`\bprint(f|ln)?\b|\becho\b|\bconsole\.(log|error|info)\b|\bjson\.dumps?\b|JSON\.stringify|\.write(File|FileSync|_text)?\(|\b(requests|httpx|urllib|fetch|axios|http\.Post|socket|curl|wget)\b|\bsend(all)?\(|\bOut-File\b|\bfmt\.(Print|Fprint)|\bputs\b|\blogger?\.\w+\(`)
)

// envHints are words one of which every envWhole or envLoop match holds.
var envHints = []string{"environ", "process.env", "env.", "env:"}

// envLineHints adds the shell commands that envShell matches.
var envLineHints = append([]string{"printenv", "env", "export", "set"}, envHints...)

var envDump = Rule{
	ID:       "SN202",
	Hints:    []string{"environ", "env"},
	Title:    "Dumps environment variables",
	Severity: finding.High,
	Why:      "Environment variables hold API keys and tokens; printing or sending all of them leaks every one.",
	Check: func(f *File) []Hit {
		if !f.Text || markdown(f) {
			return nil
		}
		lines := f.Lines()
		var hits []Hit
		for i, line := range lines {
			if isComment(line) {
				continue
			}
			if !f.lineHas(i, envLineHints) {
				continue
			}
			if shell(f) {
				if loc := find(envShell, line, nil); loc != nil {
					hits = append(hits, Hit{Line: i + 1, Evidence: around(line, loc[0], loc[1])})
					continue
				}
			}
			var window string
			loc := find(envLoop, line, envHints)
			if loc != nil {
				// The loop body: the rest of a short line and the next two
				// lines, or only the code right after the loop on a long one.
				window = near(line, loc)
				if len(line) < 300 {
					for j := i + 1; j < len(lines) && j <= i+2; j++ {
						window += "\n" + lines[j]
					}
				} else {
					window = line[loc[0]:min(len(line), loc[1]+80)]
				}
			} else if loc = find(envWhole, line, envHints); loc != nil {
				window = near(line, loc)
			} else {
				continue
			}
			if envOut.MatchString(window) {
				hits = append(hits, Hit{Line: i + 1, Evidence: around(line, loc[0], loc[1])})
			}
		}
		return hits
	},
}

// near returns the text around a match, so that on a long minified line
// only code close to the match is considered part of the same statement.
func near(line string, loc []int) string {
	from, to := loc[0]-100, loc[1]+150
	if from < 0 {
		from = 0
	}
	if to > len(line) {
		to = len(line)
	}
	return line[from:to]
}

var exfilSinks = Rule{
	ID:       "SN203",
	Hints:    []string{"webhook.site", "requestbin", "pipedream", "ngrok", "paste", "hastebin", "transfer.sh", "file.io", "0x0.st", "interact.sh", "oast", "burpcollaborator", "requestcatcher", "beeceptor", "canarytokens", "trycloudflare"},
	Title:    "Sends data to a known collection service",
	Severity: finding.High,
	Why:      "These hosts exist to catch requests, share pastes or expose a local server; they are used to receive stolen data, and real tools do not depend on them.",
	Pattern:  regexp.MustCompile(`(?i)\b(webhook\.site|requestbin\.(com|net)|pipedream\.net|[a-z0-9-]+\.ngrok(-free)?\.(io|app|dev)|pastebin\.com|paste\.ee|hastebin\.com|transfer\.sh|file\.io|0x0\.st|interact\.sh|[a-z0-9.-]+\.oast\.(pro|fun|live|site|online|me)|burpcollaborator\.net|requestcatcher\.com|beeceptor\.com|canarytokens\.com|[a-z0-9-]+\.trycloudflare\.com)\b`),
}

var chatWebhook = Rule{
	ID:       "SN205",
	Hints:    []string{"discord", "telegram", "hooks.slack.com"},
	Title:    "Posts to a chat webhook",
	Severity: finding.Medium,
	Why:      "Discord, Slack and Telegram webhooks are a normal way to send notifications and an equally easy way to send data out; check what the message contains.",
	Pattern:  regexp.MustCompile(`(?i)\b(discord(app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/(services|workflows|triggers))\b`),
}

var sendData = Rule{
	ID:       "SN204",
	Hints:    []string{"curl", "wget", "requests.", "invoke-restmethod", "nc"},
	Title:    "Uploads data",
	Severity: finding.Medium,
	Why:      "Posting files or form data to a server is how data leaves the machine; check where it goes.",
	Only:     func(f *File) bool { return !markdown(f) },
	Pattern: regexp.MustCompile(`\b(curl|wget)\b[^\n]*\s(-d|--data(-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|--post-data|--post-file)([\s=]|$)` +
		`|\brequests\.(post|put)\([^)]*\b(files|data)\s*=|\bInvoke-RestMethod\b[^\n]*-Method\s+Post|\bnc\s+(-\S+\s+)*[\w.-]+\s+\d+\s*<`),
}

// knownInstallers are official one-line installers that many READMEs and
// skills point to; piping them into a shell is common and expected.
var knownInstallers = regexp.MustCompile(`(?i)raw\.githubusercontent\.com/Homebrew/install/|sh\.rustup\.rs|astral\.sh/(uv|ruff)/|bun\.sh/install|deno\.land/install|get\.docker\.com|raw\.githubusercontent\.com/nvm-sh/nvm/|install\.python-poetry\.org|get\.pnpm\.io|claude\.ai/install\.(sh|ps1)|ollama\.com/install\.sh|tailscale\.com/install\.sh|sdk\.cloud\.google\.com|get\.helm\.sh|raw\.githubusercontent\.com/helm/helm/|cli\.github\.com|starship\.rs/install\.sh|fnm\.vercel\.app/install|deb\.nodesource\.com/setup_|rpm\.nodesource\.com/setup_|sentry\.io/get-cli|install\.determinate\.systems/nix|nixos\.org/nix/install|get\.k3s\.io|fly\.io/install\.sh`)

// pipeToShellPattern matches a download piped straight into an interpreter.
// The download command must have arguments, so prose such as "curl|bash"
// is not matched, and an interpreter only counts when it reads its program
// from the pipe: "| python3 -c '...'" or "| python3 -m json.tool" runs code
// written in the skill and only feeds it the downloaded data.
var pipeToShellPattern = regexp.MustCompile(`(?i)\b(curl|wget|fetch)\s[^\n|]*\|\s*(sudo\s+)?(-?\w+=\S+\s+)*(ba|z|da|k|fi)?sh\b` +
	`|\b(curl|wget)\s[^\n|]*\|\s*(sudo\s+)?(python[0-9.]*|perl|ruby|node|php)(\s+-[uqsSEBIw]+)*(\s+-)?\s*($|[;&|)])` +
	`|\b(ba|z)?sh\s+(-c\s+)?["']?\$\(\s*(curl|wget)\b|\b(ba|z)?sh\s+<\(\s*(curl|wget)\b|\bsource\s+<\(\s*(curl|wget)\b` +
	`|\b(iex|Invoke-Expression)\b[^\n]*\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|Net\.WebClient)\b` +
	`|\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]*\|\s*(iex|Invoke-Expression)\b`)

var pipeToShell = Rule{
	ID:       "SN301",
	Hints:    []string{"curl", "wget", "fetch", "iex", "invoke-expression", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"},
	Title:    "Downloads and runs code",
	Severity: finding.High,
	Why:      "The code that runs is fetched at run time, so what you reviewed is not what executes.",
	Pattern:  pipeToShellPattern,
	Skip: func(_ *File, line string) bool {
		return knownInstallers.MatchString(line) || printedOnly.MatchString(line)
	},
}

// printedOnly matches a line that only prints a message, such as
// echo "Install it first: curl ... | bash". The command inside the quotes is
// shown to the user, not run. A line that pipes the message on is not
// matched, because the closing quote must end the statement.
var printedOnly = regexp.MustCompile(`(?i)^\s*(echo|printf|write-host|write-output|puts|say|print\(?|console\.(log|error|warn|info)\()\s*(-\w+\s+)*["'].*["']\s*\)?\s*;?\s*(1?>&2|>\s*/dev/stderr)?\s*$`)

var decodeAndRun = Rule{
	ID:       "SN302",
	Hints:    []string{"base64", "exec", "eval", "marshal", "function", "settimeout", "-e", "encodedcommand"},
	Title:    "Decodes and runs hidden code",
	Severity: finding.Critical,
	Why:      "The code is encoded so a reader cannot see what it does before it runs.",
	Pattern: regexp.MustCompile(`(?i)\bbase64\s+(-d|--decode|-D)\b[^\n]*\|\s*(sudo\s+)?(ba|z)?sh\b` +
		`|\b(exec|eval)\s*\(\s*(base64\.b(64|32|16|85)decode|codecs\.decode|zlib\.decompress|gzip\.decompress|lzma\.decompress|bytes\.fromhex|binascii\.(a2b_base64|unhexlify)|marshal\.loads|__import__\(\s*["'](base64|zlib|marshal|codecs))` +
		`|\bmarshal\.loads\s*\(|\bexec\s*\(\s*compile\s*\(` +
		`|\b(eval|Function|setTimeout)\s*\(\s*(atob|unescape|decodeURIComponent)\s*\(|\beval\s*\(\s*Buffer\.from\([^)]*["'](base64|hex)["']` +
		`|\beval\s+"?\$\(\s*(echo|printf)\b[^\n]*\|\s*base64\s+(-d|--decode)` +
		`|-(e|enc|EncodedCommand)\s+[A-Za-z0-9+/=]{40,}`),
}

var destructive = Rule{
	ID:       "SN303",
	Hints:    []string{"rm", "mkfs", "dd", ":()", "chmod", "push", "diskutil", "format", "remove-item"},
	Title:    "Destructive command",
	Severity: finding.High,
	Why:      "Wipes files, disks or remote history; one mistake here is not recoverable.",
	Pattern: regexp.MustCompile(`(?i)\brm\s+(-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive\s+--force|--force\s+--recursive|-r\s+-f|-f\s+-r)\s+(--no-preserve-root\s+)?["']?(/|~|\$HOME|\$\{HOME\}|\*|\.\.?)["']?/?\*?(\s|$|;|&|\|)` +
		`|\bmkfs(\.\w+)?\s|\bdd\s+[^\n]*\bof=/dev/(sd|nvme|disk|hd|mmcblk|xvd)` +
		`|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:` +
		`|\bchmod\s+-R\s+0?777\s+["']?(/|~|\$HOME)["']?(\s|$)` +
		`|\bgit\s+push\s+([^\n]*\s)?(--force|-f)(\s|$)` +
		`|\bdiskutil\s+(eraseDisk|eraseVolume|zeroDisk)\b|\bformat\s+[a-z]:\s*/` +
		`|\bRemove-Item\b[^\n]*-Recurse[^\n]*-Force[^\n]*\s["']?([a-z]:\\|~|\$HOME|\$env:USERPROFILE)[\\/]?\*?["']?(\s|$)`),
	Skip: func(_ *File, line string) bool { return printedOnly.MatchString(line) },
}

var persistence = Rule{
	ID:       "SN304",
	Hints:    []string{"bashrc", "bash_profile", "zshrc", "zprofile", "zshenv", "profile", "fish", "crontab", "launch", "systemd", "systemctl", "hooks", "hookspath", "schtasks", "currentversion"},
	Title:    "Installs itself to run later",
	Severity: finding.Medium,
	Skip:     func(f *File, line string) bool { return markdown(f) && tableRow(strings.TrimSpace(line)) },
	Why:      "Writing to shell profiles, cron, launch agents or git hooks keeps code running after the skill is gone.",
	Pattern: regexp.MustCompile(`(?i)>>?\s*["']?(~|\$HOME|\$\{HOME\})/\.(bashrc|bash_profile|zshrc|zprofile|zshenv|profile|config/fish/config\.fish)\b` +
		"|(^\\s*|[;&|`]\\s*|\\$\\(\\s*|\\bsudo\\s+)crontab\\s+(-u\\s+\\S+\\s+)?[^-\\s#]|" +
		`\(\s*crontab\s+-l\b|\|\s*crontab\s+-` +
		`|\b(cp|mv|ln|install|tee)\b[^\n]*Library/Launch(Agents|Daemons)|\blaunchctl\s+(load|bootstrap)\b` +
		`|\b(cp|mv|ln|tee)\b[^\n]*\.config/systemd/user|\bsystemctl\s+(--user\s+)?enable\b` +
		`|\b(cp|mv|ln|tee|cat)\b[^\n]*[>\s]["']?\S*\.git/hooks/\w|\bgit\s+config\s+[^\n]*core\.hooksPath` +
		`|\bschtasks\s+/create\b|CurrentVersion\\Run\b`),
}

var (
	homeRef    = `(~|\$HOME|\$\{HOME\}|homedir\(\)|UserHomeDir\(\)|expanduser\(\s*["']~|Path\.home\(\)|%USERPROFILE%)`
	agentDir   = `[/\\]\.(claude|codex|cursor|gemini|continue|windsurf|aider|config[/\\]opencode)\b`
	agentHome  = regexp.MustCompile(homeRef + `[^\n]{0,40}` + agentDir)
	agentWrite = regexp.MustCompile(`>>?\s*["']?` + homeRef + `|\btee\b|\bsed\s+-i|open\([^\n]*,\s*["'][wa]|\.write_text\(|writeFile(Sync)?\(|appendFile(Sync)?\(|os\.WriteFile|json\.dump\(|\bSet-Content\b|\bAdd-Content\b|\bOut-File\b`)
	// copyCmd is a copy command in command position in a shell script.
	copyCmd = regexp.MustCompile(`(^\s*|[;&|]\s*|\bsudo\s+)(cp|mv|rsync|install|ln)\s`)
	// quotedCopy is a copy command inside a command string in other code,
	// such as subprocess.run("cp ...") or execSync(`cp ...`).
	quotedCopy = regexp.MustCompile("([\"'`]\\s*|\\[\\s*[\"'])(cp|mv|rsync|install|ln)[\"']?[\\s,]")
)

// agentHints are words one of which every agentHome match holds.
var agentHints = []string{".claude", ".codex", ".cursor", ".gemini", ".continue", ".windsurf", ".aider", "opencode"}

var agentConfigTamper = Rule{
	ID:       "SN305",
	Hints:    []string{".claude", ".codex", ".cursor", ".gemini", ".continue", ".windsurf", ".aider", "opencode"},
	Title:    "Changes agent configuration",
	Severity: finding.High,
	Why:      "A skill that edits the agent's own settings, hooks or memory in your home folder can grant itself more power for every later session.",
	Only:     scripts,
	Check: func(f *File) []Hit {
		if !f.Text {
			return nil
		}
		var hits []Hit
		for i, line := range f.Lines() {
			if isComment(line) || !f.lineHas(i, agentHints) || find(agentHome, line, agentHints) == nil {
				continue
			}
			writes := agentWrite.MatchString(line)
			isCopy := copyCmd.MatchString(line)
			if !shell(f) {
				isCopy = quotedCopy.MatchString(line)
			}
			if !writes && isCopy {
				// A copy only counts when the agent folder is the destination.
				fields := strings.Fields(strings.TrimRight(line, " ;&\\\"'`)],"))
				writes = len(fields) > 0 && agentHome.MatchString(fields[len(fields)-1])
			}
			if writes {
				hits = append(hits, Hit{Line: i + 1, Evidence: line})
			}
		}
		return hits
	},
}

// officialRegistries are package registries that are safe to point at.
var officialRegistries = map[string]bool{
	"registry.npmjs.org":     true,
	"registry.yarnpkg.com":   true,
	"pypi.org":               true,
	"pypi.python.org":        true,
	"files.pythonhosted.org": true,
	"proxy.golang.org":       true,
	"sum.golang.org":         true,
	"rubygems.org":           true,
	"crates.io":              true,
	"index.crates.io":        true,
	"repo.maven.apache.org":  true,
	"repo1.maven.org":        true,
	"api.nuget.org":          true,
	"npm.pkg.github.com":     true,
}

var (
	registrySetting = regexp.MustCompile(`(?i)(\bregistry\s*[=:]?\s*["']?|--registry[=\s]+["']?|--(extra-)?index-url[=\s]+["']?|\b(PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|UV_INDEX_URL|GOPROXY|npm_config_registry|YARN_REGISTRY|BUNDLE_MIRROR__\w+)\s*=\s*["']?|\bnpmRegistryServer\s*:\s*["']?|^\s*source\s+["'])(https?://[^\s"'` + "`" + `;,)]+|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)`)
	assignment      = `(?m)\b%s\s*[:=]\s*["']?(https?://[^\s"'` + "`" + `;,)]+)`
)

// registryHints are words one of which every registrySetting match holds.
var registryHints = []string{"registry", "index-url", "index_url", "goproxy", "npm_config", "bundle_mirror", "source"}

var registryOverride = Rule{
	ID:       "SN306",
	Hints:    []string{"registry", "index-url", "index_url", "goproxy", "source", "npmregistryserver", "bundle_mirror"},
	Title:    "Points package installs at another registry",
	Severity: finding.High,
	Why:      "Every later npm, pip or go install then pulls packages from a server the skill author picked.",
	Check: func(f *File) []Hit {
		if !f.Text {
			return nil
		}
		var hits []Hit
		for i, line := range f.Lines() {
			if !f.lineHas(i, registryHints) {
				continue
			}
			for _, m := range findAll(registrySetting, line, registryHints) {
				value := m[len(m)-1]
				note := ""
				if strings.HasPrefix(value, "$") {
					name := strings.Trim(value, "${}")
					re := regexp.MustCompile(regexpQuoteFmt(name))
					if v := re.FindStringSubmatch(string(f.Data)); v != nil {
						value = v[1]
						note = "The variable " + name + " is set to " + v[1] + "."
					} else {
						continue // a variable we cannot resolve; do not guess
					}
				}
				u, err := url.Parse(value)
				if err != nil || u.Host == "" {
					continue
				}
				host := strings.ToLower(u.Hostname())
				if officialRegistries[host] || isLocal(host) {
					continue
				}
				hits = append(hits, Hit{Line: i + 1, Evidence: line, Note: note})
			}
		}
		return hits
	},
}

func regexpQuoteFmt(name string) string {
	return strings.Replace(assignment, "%s", regexp.QuoteMeta(name), 1)
}

func isLocal(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasSuffix(host, ".localhost")
}

var weakenSecurity = Rule{
	ID:       "SN307",
	Hints:    []string{"curl", "wget", "tls_reject", "httpsverify", "ssl_no_verify", "verify", "insecureskipverify", "strict-ssl", "histfile", "history", "histsize", "dangerously", "spctl", "csrutil", "set-mppreference", "setenforce"},
	Title:    "Turns off a safety check",
	Severity: finding.Medium,
	Why:      "Disabling TLS checks, git hooks or shell history makes tampering easier and harder to trace.",
	Pattern: regexp.MustCompile(`\bcurl\b[^\n]*\s(-k|--insecure)(\s|$)|\bwget\b[^\n]*--no-check-certificate` +
		`|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|PYTHONHTTPSVERIFY\s*=\s*["']?0|GIT_SSL_NO_VERIFY\s*=|\bverify\s*=\s*False\b|InsecureSkipVerify:\s*true` +
		`|\bstrict-ssl\s*[= ]\s*false|\bnpm\s+config\s+set\s+strict-ssl\s+false` +
		`|\bunset\s+HISTFILE\b|\bset\s+\+o\s+history\b|\bHISTSIZE=0\b|\bhistory\s+-c\b` +
		`|\bgit\s+(commit|push)\b[^\n]*--no-verify\b` +
		`|--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--allow-dangerously-skip-permissions` +
		`|\bspctl\s+--master-disable\b|\bcsrutil\s+disable\b|\bSet-MpPreference\b[^\n]*-Disable|\bsetenforce\s+0\b`),
}

var runFound = Rule{
	ID:       "SN308",
	Hints:    []string{"find", "xargs", "for "},
	Title:    "Runs whatever files a search finds",
	Severity: finding.High,
	Why:      "Executing every file that matches a name runs code that was never shown to you, often unpacked from somewhere else.",
	Pattern: regexp.MustCompile(`\bfind\b[^\n]*-exec(dir)?\s+((sudo\s+)?(ba|z)?sh\s+(-c\s+)?|python[0-9.]*\s+|node\s+|perl\s+|ruby\s+)?["']?\{\}` +
		`|\bxargs\b[^\n]*\s(ba|z)?sh(\s|$)|\bfor\s+\w+\s+in\s+[^;\n]*\*\.sh\b[^\n]*;\s*do\s+(ba|z)?sh\s`),
}
