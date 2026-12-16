#!/usr/bin/env node
// Launcher for the skillsniffer binary.
//
// npm installs exactly one of the optional platform packages listed in
// package.json, the one whose "os" and "cpu" match this machine. This script
// finds that package's binary and runs it with the same arguments, standard
// streams and exit code. Nothing is downloaded at install or run time.
//
// The Windows x64 binary is the exception: it ships inside this package,
// because npm's spam filter refuses the name skillsniffer-win32-x64.
"use strict";

const { spawnSync } = require("node:child_process");
const path = require("node:path");

const platforms = {
  "darwin arm64": "skillsniffer-darwin-arm64",
  "darwin x64": "skillsniffer-darwin-x64",
  "linux arm64": "skillsniffer-linux-arm64",
  "linux x64": "skillsniffer-linux-x64",
  "win32 arm64": "skillsniffer-win32-arm64",
  "win32 x64": null, // bundled in bin/win32-x64
};

function binaryPath() {
  const key = `${process.platform} ${process.arch}`;
  const pkg = platforms[key];
  if (pkg === null) {
    return path.join(__dirname, key.replace(" ", "-"), "skillsniffer.exe");
  }
  if (!pkg) {
    fail(
      `skillsniffer has no prebuilt binary for ${key}.\n` +
        "Install it with Go instead: go install github.com/sumitroajiprabowo/skillsniffer@latest",
    );
  }
  const exe = process.platform === "win32" ? "skillsniffer.exe" : "skillsniffer";
  try {
    return require.resolve(`${pkg}/bin/${exe}`);
  } catch {
    fail(
      `The package ${pkg} is missing. It is an optional dependency of skillsniffer,\n` +
        "so it is skipped when optional dependencies are turned off (for example\n" +
        "--omit=optional or --no-optional). Reinstall with optional dependencies enabled.",
    );
  }
}

function fail(message) {
  process.stderr.write(`skillsniffer: ${message}\n`);
  process.exit(2);
}

const result = spawnSync(binaryPath(), process.argv.slice(2), { stdio: "inherit" });
if (result.error) {
  fail(`could not start ${path.basename(process.argv[1])}: ${result.error.message}`);
}
if (result.signal) {
  // Re-raise the signal so the caller sees the same way of exiting.
  process.kill(process.pid, result.signal);
}
process.exit(result.status ?? 2);
