#!/usr/bin/env node
// Builds the npm packages from a GoReleaser run.
//
// Usage: node npm/build.mjs <version> [dist-dir] [out-dir]
//
// For every binary in <dist-dir>/artifacts.json (GoReleaser's own list of
// what it built) this writes a platform package to <out-dir>, such as
// skillsniffer-darwin-arm64, holding that one binary. It then writes the main
// skillsniffer package, whose launcher picks the right platform package at
// run time. All packages get the same version. Nothing here touches the
// network; publishing is a separate step.
import { chmodSync, copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");

const [version, distArg = "dist", outArg = "npm/out"] = process.argv.slice(2);
if (!version || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) {
  console.error("usage: node npm/build.mjs <version without v, such as 1.2.3> [dist-dir] [out-dir]");
  process.exit(2);
}
const dist = resolve(root, distArg);
const out = resolve(root, outArg);

// GoReleaser names and npm names for the same platform.
const npmOS = { darwin: "darwin", linux: "linux", windows: "win32" };
const npmCPU = { amd64: "x64", arm64: "arm64" };

const main = JSON.parse(readFileSync(join(here, "skillsniffer", "package.json"), "utf8"));
const artifacts = JSON.parse(readFileSync(join(dist, "artifacts.json"), "utf8"));
const binaries = artifacts.filter((a) => a.type === "Binary" && npmOS[a.goos] && npmCPU[a.goarch]);

rmSync(out, { recursive: true, force: true });

// Platforms whose binary goes inside the main package instead of a package
// of its own (see the launcher for why).
const bundled = new Set(["win32-x64"]);

const built = [];
const toBundle = [];
for (const a of binaries) {
  const os = npmOS[a.goos];
  const cpu = npmCPU[a.goarch];
  const name = `skillsniffer-${os}-${cpu}`;
  const exe = os === "win32" ? "skillsniffer.exe" : "skillsniffer";
  if (bundled.has(`${os}-${cpu}`)) {
    toBundle.push({ dir: `${os}-${cpu}`, exe, path: resolve(root, a.path) });
    built.push(`bundled:${os}-${cpu}`);
    continue;
  }
  const dir = join(out, name);
  mkdirSync(join(dir, "bin"), { recursive: true });
  copyFileSync(resolve(root, a.path), join(dir, "bin", exe));
  chmodSync(join(dir, "bin", exe), 0o755);
  copyFileSync(join(root, "LICENSE"), join(dir, "LICENSE"));
  writeFileSync(
    join(dir, "README.md"),
    `# ${name}\n\nThe ${os} ${cpu} binary of [skillsniffer](https://github.com/sumitroajiprabowo/skillsniffer).\n` +
      "Install `skillsniffer` instead; it picks this package when it matches your machine.\n",
  );
  writeJSON(join(dir, "package.json"), {
    name,
    version,
    description: `The ${os} ${cpu} binary of skillsniffer.`,
    homepage: main.homepage,
    repository: main.repository,
    license: main.license,
    author: main.author,
    os: [os],
    cpu: [cpu],
    files: [`bin/${exe}`],
    preferUnplugged: true,
  });
  built.push(name);
}

const expected = Object.keys(main.optionalDependencies);
const missing = [
  ...expected.filter((n) => !built.includes(n)),
  ...[...bundled].filter((p) => !built.includes(`bundled:${p}`)),
];
if (missing.length > 0) {
  console.error(`missing binaries for: ${missing.join(", ")}`);
  process.exit(1);
}

const mainDir = join(out, "skillsniffer");
mkdirSync(join(mainDir, "bin"), { recursive: true });
copyFileSync(join(here, "skillsniffer", "bin", "skillsniffer.js"), join(mainDir, "bin", "skillsniffer.js"));
chmodSync(join(mainDir, "bin", "skillsniffer.js"), 0o755);
for (const b of toBundle) {
  mkdirSync(join(mainDir, "bin", b.dir), { recursive: true });
  copyFileSync(b.path, join(mainDir, "bin", b.dir, b.exe));
  chmodSync(join(mainDir, "bin", b.dir, b.exe), 0o755);
}
copyFileSync(join(root, "LICENSE"), join(mainDir, "LICENSE"));
copyFileSync(join(root, "README.md"), join(mainDir, "README.md"));
writeJSON(join(mainDir, "package.json"), {
  ...main,
  version,
  optionalDependencies: Object.fromEntries(expected.map((n) => [n, version])),
});

console.log(`built ${built.length - toBundle.length + 1} packages for ${version} in ${out}`);

function writeJSON(path, value) {
  writeFileSync(path, JSON.stringify(value, null, 2) + "\n");
}
