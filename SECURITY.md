# Security policy

## Reporting

Report these privately through a
[security advisory](https://github.com/sumitroajiprabowo/skillsniffer/security/advisories/new):

- a way to get a malicious skill, plugin or config past skillsniffer that is not already public;
- a bug in skillsniffer itself, such as a crafted archive or repository that makes it write outside
  its temporary folder, follow a symbolic link, run code or crash.

Please do not open a public issue for these until a fix is released. You will get a reply within a
week, and credit in the release notes if you want it.

A missed pattern that is already public, for example one described in a blog post, is fine to
report as a normal issue with the
[missed-detection form](https://github.com/sumitroajiprabowo/skillsniffer/issues/new?template=missed-detection.yml).

## Supported versions

Fixes go into the latest release only. Update with the same command you installed with, such as
`npm install -g skillsniffer@latest` or `brew upgrade skillsniffer`.

## What skillsniffer guarantees

skillsniffer reads files and never runs them. When it downloads a GitHub URL it writes the files
into a new temporary folder with permissions `0644`, rejects paths that would leave that folder,
records symbolic links instead of creating them, and deletes the folder when the scan ends.
Archives inside a target are opened in memory, with limits on their size and number of entries.

It does not guarantee that a target is safe. See [Limits](README.md#limits).
