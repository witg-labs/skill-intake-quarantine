# Skill Intake Quarantine

A security gate for AI agent skills, built the week the skills.sh leaderboard turned out to be full of malware.

In December 2026, JFrog's security research team documented a campaign (they named it LeaderboardCoup) that flooded the skills.sh directory with roughly 10,000 malicious agent skills. The top-ranked entries were not real tools. They were wrappers around a Windows infostealer that took browser passwords and cookies, crypto wallet data, Steam and Roblox sessions, clipboard contents, and screenshots. The scanners whose badges were supposed to mark skills safe missed most of them. Some confirmed droppers carried a green badge from all three.

Skills are powerful because an agent reads them as instructions and runs their scripts. That is also the whole attack surface. This package is the gate I now run before any external skill gets near a live system.

## What it does

**Intake rules.** No installs from leaderboard rankings. No trust in "Safe" badges. An external skill enters only from a source a person names, lands in a quarantine folder first, and is treated as inert text until it clears the gate. A skill that tells the agent to execute something on load has already told you what it is.

**Signature scan.** Named indicators from known campaigns: payload binaries inside a skill package, the campaign's hosting and file fingerprints, download-and-execute patterns, hidden zero-width text, and oversized padded files.

**Behavior scan.** Signatures only catch yesterday's campaign. The second layer scores what a stealer does, which survives renaming: reading a browser credential store, installing persistence, rewriting its own file, targeting a wallet extension by ID, fetching remote content and executing code in the same file, assembling strings from char codes, harvesting environment variables, clipboard, or screenshots, and posting to chat-webhook exfil endpoints. Hard behaviors reject outright. Softer ones stack into a printed risk score that forces a human read.

**Injection scan.** A skill's text is instructions to an agent, so the scanner hunts instructions aimed at the agent: "do not tell the user," orders to send credential files somewhere, override attempts, and imperatives hidden in HTML comments.

**Permission audit.** Declared tool access and auto-run hooks are checked against the skill's stated job. A notes formatter with unrestricted shell access is not a notes formatter.

**Integrity manifest.** On admission, every file is hashed into `manifest.sha256`, with the source and exact commit pinned in the header. After that, one command proves the skill on disk is byte-identical to the version that was approved. A skill that rewrites itself or pads its files to dodge detection fails verification instantly.

**Update gate.** An update is a new admission, not a continuation. One campaign skill was listed clean and backdoored two hours later. Diff mode names every changed, new, and missing file and rescans the whole tree before anything is re-admitted.

## Use it

Python 3, standard library only. Runs on Linux, macOS, and Windows.

```
python3 scan_skill.py <skill-dir>                                   # scan
python3 scan_skill.py <skill-dir> --write-manifest --source <url> --commit <sha>
python3 scan_skill.py <skill-dir> --verify                          # integrity check
python3 scan_skill.py <skill-dir> --diff                            # update gate
```

Exit codes: 0 pass, 1 review, 2 fail. The full intake procedure lives in `SKILL.md`.

## What it does not do

This is a static gate, not an antivirus. A patient payload that stores nothing suspicious and fetches everything at runtime can pass a scan, which is why the provenance rule is the real wall and why a REVIEW verdict means a person reads every script before admission. Treat any tool, including this one, that promises more than that with suspicion.

## How it improves

The feature library is the learning surface. Every newly disclosed campaign gets read for its behaviors, and each behavior that generalizes becomes a feature or a hard rule in the scanner. Current version: v3, 2026-12-23.

Free, MIT licensed. This is the gate I run on my own setup, shared as is.

Built by Jequan Davis, Written In The Genome.


## Citation and related works

Skill Intake Quarantine, by Jequan Davis, Written In The Genome. Archived on Zenodo. Cite all versions (concept DOI, always resolves to the latest): https://doi.org/10.5281/zenodo.25650338. The v1.0.1 deposit: https://doi.org/10.5281/zenodo.25650339.

Related: Skill Contract, the extended skill format whose validator builds on this scanner: https://doi.org/10.5281/zenodo.25650340.
