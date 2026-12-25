# Changelog

Every change, why it was made, and what it breaks. Newest first.

## 2026-12-25 · codex · Scanner version checks (b46470d)

- Included the scoped Socket CLI registry and active executable paths in the weekly check. Missing Socket or malformed release data returns 3. Updated the linked intake instructions and added offline regression coverage.

## 2026-12-22 (Claude Code) — Socket batching, unreleased

- **Fix, Tier 2c root cause (pendingScan):** Socket answers a large batch request with every package `pendingScan` (null score), while answering the same names normally in small batches. Measured live on Voicebox's 71 npm names, same minute, same names: 71 and 50 per request → all pendingScan; 20, 5 and 1 per request → all scored (clsx and react included). The cut-off is between 21 and 50. The script sent up to 100 per request, so Voicebox (71) and Paperclip (189) came back entirely pending on 12/18–12/21. Requests are now split into batches of `SBP_SOCKET_BATCH` (default 20). **Cost:** each request costs 100 quota units whatever its size, so a 71-package repo now costs 400 units (was 100) and Paperclip (189) needs 1,000, two hours of free-plan quota.
- **Tier 2c, quota mid-scan:** when a later batch hits HTTP 429, results from batches that answered are kept, and the packages in refused batches are listed by name as NOT checked (gap, exit `3`). Before, one 429 discarded every result for that ecosystem.
- **Fix, Tier 2c (leftover Codex finding):** the per-ecosystem names file is re-counted against the dependency list; a failed or short write is now an ENGINE ERROR (exit `3`), never a silently skipped check. An unreadable dependency list is also a gap.
- Tests: `tests/engine-failures.sh` grows to 22 checks. The Socket stub now answers per name like the real API (over 20 names per request → all pendingScan), plus a 25-package repo, a quota-after-first-batch run, and a truncated names-file write. The previous commit (f8a54b0) fails 5 of the new checks.
- Codex review (`group/openai-thrifty`), fixed: unreadable dependency list skipped Socket silently; "not checked" wording blamed quota for any refused batch; exact unchecked names now asserted. Not fixed, with reason: rows with `notFound` from an ok batch while another batch 429s are real Socket answers (a 429 only on stderr with ok data was a guess, never seen live); a malformed later batch discards earlier partial results but still fails closed (exit `3`).

## 2026-12-18 (Claude Code) — v2.1.2

- **Round 2 (Codex `group/openai-thrifty` review of 46eca54 + Paperclip/OpenWhispr re-scans), fixed:**
  - **Tier 1c, false clean (since v1):** a repo's own `.gitleaks.toml` was honoured (no `--config` was passed, despite the comment); `paths = [".*"]` gave rc 0 + `[]` = "clean". Now runs with our own config (`[extend] useDefault = true`). A repo `.gitleaksignore` is always read and cannot be disabled, so gitleaks now scans through a symlink at a random temp path: the repo cannot predict the fingerprints it would need. Verified with real gitleaks in the test.
  - **Tier 1c → Tier 3 (since v1):** a literal NUL byte in the jq separator was dropped by bash, so gitleaks findings never reached the flagged-file list. Now `\u0000`.
  - **Tier 2c, Paperclip root cause:** Socket answered all 189 Paperclip packages with alert `pendingScan` (not analysed yet, null score), with quota to spare. That read as "unknown to Socket". Packages now classify as scored / pending ("re-run in a few minutes") / notFound (the only ones listed as not on the registry) / no answer (ENGINE ERROR). HIGH/CRITICAL alerts on unscored artifacts are no longer dropped; a non-list `alerts` is a parse error.
  - **Tier 2c, 429 wording** (requested by the OpenWhispr session; Socket stays on the free plan): "Socket hourly quota spent — wait an hour and re-run" (500 units/hour, 1,000 scans/month). Also matches `HTTP 429` / `429 Too Many Requests`.
  - gitleaks temp dir is now cleaned on INT/TERM too.
- **Round 2, not fixed:** an unchecked write of the per-ecosystem names file could skip a Socket list without a gap (disk-full class failure).
- Re-scans with this code: `paperclipai/paperclip` Tier 1c lists 385 findings (was "clean"); `OpenWhispr/openwhispr` lists 22 (14 generic-api-key, 8 curl-auth-header; was "clean"), Socket correctly "quota exhausted". Reports in `ACTIVE/tools/temp/repos/rescan-2026-12-18/`.
- **Fix, Tier 1c (false clean):** gitleaks wrote its report to `/dev/stdout`. gitleaks 8.30.1 cannot open it inside `$(...)` on macOS, exits `1` (its "leaks found" code) with empty output, and the script read that as "clean". Found by Codex 2026-12-17 (52 hidden matches across 4 repos), reproduced on `paperclipai/paperclip` (385 hidden). The report now goes to a private `mktemp` file (mode 600, deleted after parsing). Only a parseable JSON array whose count agrees with the exit code counts; empty, unparseable, rc>1, or rc 1 with zero findings is ENGINE ERROR (exit `3`), with gitleaks' last stderr lines shown.
- **Fix, Tier 2c (misreport):** Socket HTTP 429 ("Insufficient quota… Requires 100") was reported as "N npm package(s) unknown to Socket" listed as dependency-confusion targets (Paperclip: 189 of 189). 429/quota text in Socket's JSON or stderr now reports **quota exhausted** (ENGINE ERROR, exit `3`). Socket scoring 0 of N packages with no error text is also ENGINE ERROR, not N unknowns.
- Banner and `SBP_VERSION` bumped to 2.1.2 (banner still said 2.1.0 after the 2.1.1 release).
- **Codex review (same day), fixed:** gitleaks output must be exactly one JSON array (two documents gave a multiline count that fell through to "clean"); gitleaks runs with `--redact` and an EXIT trap removes the temp report if the scan is interrupted; Socket rows count as scored only with a numeric `score.supplyChain` (a `{}` score no longer counts); unchecked `mktemp -d` in Tier 2c now records a gap; quota detection reads only stderr and non-ok results, never package data.
- **Codex review, not fixed (logged in STATUS):** when SOME of a batch scores, names with no row at all are still listed "unknown to Socket" instead of requiring an explicit `notFound`; and a list where every package is genuinely `notFound` now reads ENGINE ERROR (still exit `3`, fail-closed).
- New regression test `tests/engine-failures.sh` + CI job: stub engines plus one real-gitleaks case, 15 checks, each asserting its own gap line or flagged file. v2.1.1 fails 12 of 15; fixed script passes all. No network, no Socket quota.
- Reports made before this date with gitleaks "clean" or a long "unknown to Socket" list should be re-scanned.

## 2026-12-12 (Claude Code)

- **Fix, Tier 2c:** every scoped npm package (`@types/node`, `@modelcontextprotocol/sdk`…) was reported "unknown to Socket", forcing a false exit `3`. Socket returns the scope in `namespace` and the rest in `name`; the script compared only `name`. It now rebuilds `namespace/name`. Found scanning `infranodus/mcp-server-infranodus` (10 false unknowns; 18/18 scored after the fix).
- **Fix, Tier 2c (Codex review):** the requested-vs-scored comparison mapped `.` and `_` to `-` for every ecosystem, so on npm a scored `foo-bar` could hide a missing `foo.bar`. npm now matches exact (lowercased); PyPI keeps PEP 503 folding (runs of `-_.` → `-`). Rows without a usable name are dropped, and a jq parse failure now records a gap (exit `3`) instead of an empty miss list.
- Tagged and released as **v2.1.1**; open gaps tracked in issue #1.
- New regression fixture `tests/fixtures/scoped-npm` (expect Tier 2c "2 requested, 2 scored").
- **Not fixed (Codex review, logged in STATUS):** npm aliases (`"x": "npm:real-pkg"`) are looked up by alias, and Tier 2c scores the latest release, not the pinned version.

## 2026-12-10 (Claude Code)

- Branch protection (Qoder review, Dec 2): `protect-main` ruleset now requires the 3 CI checks before a PR merges; admin bypass kept for direct pushes. GitHub setting, no code change.
- Added the scanner-ladder diagram (`docs/scanner-ladder.svg`, made in Archify) as the README banner. Docs only, no behaviour change.

## 2026-12-10 (Codex)

- Removed the obsolete `gpt-5.6-sol` override from the Tier 3 README example. The example now follows the generated command and uses the configured Codex model.

## 2.1.0 — 2026-11-24 (Claude Code)

**Behaviour change:** the script now runs Socket itself (new **Tier 2c**). A machine
without the `socket` CLI, or logged out, or out of API quota, now gets exit `3` (scan
incomplete) on any repo that declares npm/PyPI dependencies. Repos with no dependencies
are unaffected. A package with a critical or high Socket alert now exits `2`.

### Added

- **Tier 2c — malicious packages (Socket).** Runs `socket package shallow` over the
  dependency list and reports the lowest supply-chain score, any critical/high alerts,
  and any declared package Socket has never seen (private, typo, or dependency
  confusion). Why: this was a "you run it" handoff, and on 2026-11-24 an agent skipped
  it and reported a repo clean. A step nobody runs fails toward clean, same as a missing
  engine. Not in preflight because it needs an account; absent is a gap, not a refusal.
- Dependency names are validated before they become CLI arguments (a `package.json` key
  like `--config=x` is refused and reported), and Socket runs from an empty temp dir.
- Socket's version is stamped on the report's Engines line.

### Fixed

- **False "scan incomplete" on comment-only `requirements.txt`.** A file holding only
  comments made `grep` exit 1, which was counted as a parse error and forced exit `3`.
  Found on `tradermonty/claude-trading-skills`: 17 such files, 17 phantom parse errors.
- Inline `# comments` in `requirements.txt` were glued onto the package name
  (`manifoldbt#unpinned:floor…`). Stripped now.
- The printed Tier 3 command hardcoded `-m gpt-5.6-sol`. A model id the local CLI does
  not serve fails the whole review with an empty answer. `-m` is now printed only when
  `SBP_REVIEW_MODEL` is set.

### Known limits

- Socket's free plan is quota-limited: each lookup call costs 100 units, so several
  scans in a row can hit `429`. The report prints the reason and the scan exits `3`.
- The Tier 3 flagged-file list holds absolute quarantine paths; after the repo is moved
  to its permanent home those paths are dead. Run Tier 3 before the move.

## 2.0.0 — unreleased (2026-10-30)

**Breaking:** `trivy` is now a required engine. Without it the script exits `1` and
refuses to scan, the same as any other missing engine. Verdicts can also change: a
repo that previously exited `0` or `4` now exits `2` if its lockfile pins a version
with a HIGH or CRITICAL CVE.

### Docs (2026-11-24, Claude Code)

`agents/repo-intake.md`: Socket is a CLI at `~/.local/bin/socket`, not an MCP tool, and
the Tier 2 row now carries the exact `socket package shallow` command. Why: an agent
skipped the Socket step and reported the tool missing after only searching for an MCP.

### Added
- **Tier 2b — known vulnerabilities (Trivy).** Reads lockfiles for every ecosystem
  Trivy supports, lists the worst 30 CVEs with the fixed version, and sets exit `2`
  on any HIGH/CRITICAL. Closes the gap where Gate 1 had no CVE check at all:
  `mvschwarz-openrig` passed v1.0.0 carrying two critical CVEs; v2.0.0 reports
  CRITICAL=2 HIGH=29 on the same clone.
- Self-suppression guard for Trivy, matching the gitleaks one: it runs from an empty
  temp directory with `--config ""` and `--ignorefile ""`, so a scanned repo cannot
  ship a `trivy.yaml` or `.trivyignore` that hides its own CVEs.
- `trivy` row in `--check-engines`, and in the engine versions stamped on every report.
- README: Troubleshooting table of problems people actually hit; `SBP_OUTPUT_DIR` and
  `SBP_REVIEW_MODEL` documented.
- CI installs a pinned Trivy release.

### Changed
- Version string defined once (`SBP_VERSION`) instead of three hard-coded copies.
- Tier 2 note no longer says Go/Rust/Ruby are unchecked; Tier 2b covers their lockfiles.

- `agents/repo-intake.md`: absolute script path, exit `4` described as the default
  (it still said "`--strict` only"), quarantine is the script's own `.quarantine/`,
  full path to `snapshot-claude.sh`, and a note that Socket catches malicious packages
  while Trivy only knows CVEs. Promoted to a live skill on Jonathan's machine, replacing
  the retired `safe-install`. skill-forge validator: 100/100, 0 issues.
- README Tier 3 example: the old one read a `flagged-files.txt` that no longer exists.
  Now NUL-safe stdin, read-only sandbox, verdict written to a file.
- STATUS: stale "repo is private" lines corrected.

### Fixed (2026-11-15, Claude)
- **skillspector results no longer vanish on multi-skill repos.** skillspector prints
  "Warning: Found N skills in this directory. Use --recursive ..." on STDOUT ahead of
  its JSON. The raw output failed `jq`, so Tier 1b reported "ENGINE ERROR — UNKNOWN"
  and exit `3` while the engine had in fact scored the repo. Caught on
  `Jakeschincariol/day-trader-skill` (11 skills): reported UNKNOWN, real result
  100/100 CRITICAL, 34 issues. New `spector_json()` drops everything before the JSON
  object; both call sites (verdict and issue detail) use it. Same repo now exits `2`.
  Verified: `benign` → exit 0 (unchanged); `suspicious` → exit 2 both before and after
  this change (skill-scanner 2.3.2 now rates it HIGH — the "exit 4" below is stale).

### Not changed (on purpose)
- CVE findings are not routed to the Tier 3 file list. A model reading a lockfile
  answers nothing; the decision is "upgrade or decline", which the report states.
- Trivy runs `--scanners vuln` only. Its secret scanner duplicates gitleaks, and IaC
  misconfig answers "is this safe to deploy", not "is this safe to install".

### Verified (this machine, before commit)
- `tests/fixtures/benign` → exit 0; `tests/fixtures/suspicious` → exit 4 (unchanged).
- `mvschwarz-openrig` → exit 2, CRITICAL=2 HIGH=29 MEDIUM=52 LOW=7.
- `bash -n` passes. shellcheck runs in CI only (not installed locally).

## 1.0.0 — 2026-10-26

First public release. Tiered ladder (triage → two engines + gitleaks + unicode sweep +
surface grep → dependency list → cheap-model review → main-model review), fail-closed
preflight, sub-HIGH findings exit `4`. History before this lives in `STATUS.md`.
