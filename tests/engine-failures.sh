#!/usr/bin/env bash
# Regression: an engine that fails quietly, or a repo that silences one, must never
# read as "clean". Runs the scanner against tests/fixtures/scoped-npm with STUB
# engines on PATH, so it needs only bash, jq, git and python3: no network, no Socket
# quota. If a real gitleaks is installed, one extra case runs it for real.
#
# gitleaks (Tier 1c)
#   gl-stdout-fail  exits 1 with an empty report (8.30.1 failing to open /dev/stdout,
#                   Paperclip 2026-12-17) → ENGINE ERROR, never "clean".
#   gl-two-docs     two JSON documents → ENGINE ERROR (must be exactly one array).
#   gl-findings     findings listed repo-relative AND routed to the Tier 3 flagged list
#                   (a literal NUL in the script once emptied that list).
#   gl-real-bypass  REAL gitleaks: the repo ships .gitleaks.toml allowlisting every
#                   path plus a .gitleaksignore; the planted key must still be found.
# Socket (Tier 2c)
#   sk-429-json / sk-429-stderr  HTTP 429 → "hourly quota spent", never "unknown".
#   sk-pending      every row pendingScan (Paperclip 2026-12-18) → "not yet analysed".
#   sk-notfound     rows with notFound → the "not on the public registry" list.
#   sk-empty        no rows at all → ENGINE ERROR "no score", not "unknown".
#   sk-bad-score    score {} → not scored → ENGINE ERROR.
#   sk-hi-unscored  a CRITICAL alert on an unscored artifact of a scored package
#                   is still reported.
#   healthy         clean gitleaks + 2 scored → no gitleaks/socket gap at all.
# Other engines are stubbed to fail, so every run exits 3; each case is therefore
# proven by its OWN gap line (or its absence) in the report's "Scan incomplete" list.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REAL_GL="$(command -v gitleaks || true)"
WORK="$(cd "$(mktemp -d)" && pwd -P)"; trap 'rm -rf "$WORK"' EXIT
BIN="$WORK/bin"; mkdir -p "$BIN" "$WORK/out"
for t in jq git python3; do ln -s "$(command -v "$t")" "$BIN/$t"; done

stub() { printf '#!/usr/bin/env bash\n%s\n' "$2" > "$BIN/$1"; chmod +x "$BIN/$1"; }
# Engines this test does not exercise: report a version, then fail (each is its own gap).
for t in skill-scanner skillspector trivy; do stub "$t" '[[ "${1:-}" == "--version" || "${1:-}" == "version" ]] && { echo "0.0.1"; exit 0; }; exit 2'; done

# Like real gitleaks, findings carry the --source path as given.
stub gitleaks '
[[ "${1:-}" == "--version" || "${1:-}" == "version" ]] && { echo "8.30.1"; exit 0; }
rp=""; src=""
while [[ $# -gt 0 ]]; do case "$1" in --report-path) rp="$2" ;; --source) src="${2%/}" ;; esac; shift; done
case "$GL_MODE" in
  stdout-fail) echo "FTL Report path is not writable: /dev/stdout error=\"open /dev/stdout: permission denied\"" >&2; exit 1 ;;
  findings)    printf "[{\"File\":\"%s/package.json\",\"StartLine\":3,\"RuleID\":\"generic-api-key\"}]" "$src" > "$rp"; exit 1 ;;
  clean)       printf "[]" > "$rp"; exit 0 ;;
  two-docs)    printf "[] []" > "$rp"; exit 0 ;;
esac'

Q="Socket API POST request failed (429): Too Many Requests (reason: Insufficient quota for API route. Requires 100, but token has only 56.)"
LP='"name":"left-pad","version":"1.3.0"'
TN='"name":"node","namespace":"@types","version":"22.0.0"'
OK1='"score":{"supplyChain":0.9},"alerts":[]'
stub socket "
[[ \"\${1:-}\" == \"--version\" ]] && { echo 1.1.102; exit 0; }
case \"\$SK_MODE\" in
  429-json)    echo '{\"ok\":false,\"message\":\"Socket API error\",\"cause\":\"$Q\"}'; exit 1 ;;
  429-stderr)  echo '$Q' >&2; echo '{\"ok\":true,\"data\":[{$TN,\"score\":null}]}'; exit 0 ;;
  pending)     echo '{\"ok\":true,\"data\":[{$LP,\"score\":null,\"alerts\":[{\"type\":\"pendingScan\",\"severity\":\"middle\"}]},{$TN,\"score\":null,\"alerts\":[{\"type\":\"pendingScan\",\"severity\":\"middle\"}]}]}'; exit 0 ;;
  notfound)    echo '{\"ok\":true,\"data\":[{$LP,$OK1},{$TN,\"score\":null,\"alerts\":[{\"type\":\"notFound\",\"severity\":\"low\"}]}]}'; exit 0 ;;
  empty)       echo '{\"ok\":true,\"data\":[]}'; exit 0 ;;
  bad-score)   echo '{\"ok\":true,\"data\":[{$LP,\"score\":{}},{$TN,\"score\":{}}]}'; exit 0 ;;
  hi-unscored) echo '{\"ok\":true,\"data\":[{$LP,$OK1},{$LP,\"score\":null,\"alerts\":[{\"type\":\"malware\",\"severity\":\"critical\"}]},{$TN,$OK1}]}'; exit 0 ;;
  healthy)     echo '{\"ok\":true,\"data\":[{$LP,$OK1},{$TN,$OK1}]}'; exit 0 ;;
  per-name|quota-after-1)
    # Answers per requested name, like the real API: a request with more than 20
    # names comes back all pendingScan (measured 2026-12-22). quota-after-1 refuses
    # every request after the first with the real 429 text.
    shift 3; names=(); for a in \"\$@\"; do [[ \"\$a\" == --* ]] || names+=(\"\$a\"); done
    n=\$(( \$(cat \"\$SK_CALLS\" 2>/dev/null || echo 0) + 1 )); echo \"\$n\" > \"\$SK_CALLS\"
    echo \"\${#names[@]}\" >> \"\$SK_CALLS.sizes\"
    if [[ \"\$SK_MODE\" == quota-after-1 && \$n -gt 1 ]]; then echo '{\"ok\":false,\"message\":\"Socket API error\",\"cause\":\"$Q\"}'; exit 1; fi
    rows=''; for nm in \"\${names[@]}\"; do
      if [[ \${#names[@]} -gt 20 ]]; then r=\"{\\\"name\\\":\\\"\$nm\\\",\\\"score\\\":null,\\\"alerts\\\":[{\\\"type\\\":\\\"pendingScan\\\",\\\"severity\\\":\\\"middle\\\"}]}\"
      else r=\"{\\\"name\\\":\\\"\$nm\\\",\\\"version\\\":\\\"1.0.0\\\",\\\"score\\\":{\\\"supplyChain\\\":0.9},\\\"alerts\\\":[]}\"; fi
      rows=\"\${rows:+\$rows,}\$r\"; done
    echo \"{\\\"ok\\\":true,\\\"data\\\":[\$rows]}\"; exit 0 ;;
esac"

# A truncated names-file write (disk full, I/O error): the real grep, except that the
# one call writing the Socket name list keeps only its first line.
REAL_GREP="$(command -v grep)"
stub grep "
if [[ -n \"\${SHORT_NAMES:-}\" && \$# -eq 2 && \"\$1\" == -E && \"\$2\" == '^(@['* ]]; then \"$REAL_GREP\" \"\$@\" | head -1; exit 0; fi
exec \"$REAL_GREP\" \"\$@\""
# A repo with 25 npm dependencies: more than one 20-name batch.
BIG="$WORK/big-npm"; mkdir -p "$BIG"
{ printf '{"name":"big","dependencies":{'; for i in $(seq 1 25); do printf '%s"pkg-%02d":"1.0.0"' "$([[ $i -gt 1 ]] && echo ,)" "$i"; done; printf '}}\n'; } > "$BIG/package.json"
export SK_CALLS="$WORK/sk-calls"

FAILS=0
fail() { echo "FAIL [$1]: $2"; FAILS=$((FAILS+1)); }
stub curl '
case "${!#}" in
  https://pypi.org/pypi/cisco-ai-skill-scanner/json) echo "{\"info\":{\"version\":\"0.0.1\"}}" ;;
  https://api.github.com/repos/gitleaks/gitleaks/releases/latest) echo "{\"tag_name\":\"v8.30.1\"}" ;;
  https://api.github.com/repos/NVIDIA/skillspector/releases/latest|https://api.github.com/repos/aquasecurity/trivy/releases/latest) echo "{\"tag_name\":\"v0.0.1\"}" ;;
  https://registry.npmjs.org/@socketsecurity%2fcli/latest) echo "{\"version\":\"$SOCKET_LATEST\"}" ;;
  *) exit 1 ;;
esac'
check_versions() {
  local output code
  output="$(SOCKET_LATEST="$1" PATH="$BIN:/usr/bin:/bin" bash "$ROOT/scan-before-pull.sh" --check-engines)"
  code=$?
  if [[ "$code" == "$2" && "$output" == *"$BIN/socket"* && "$output" == *"$3"* ]]; then
    echo "ok   [versions-$1]"
  else
    fail "versions-$1" "exit $code, expected $2: $output"
  fi
}
check_versions 1.1.102 0 "All engines current"
check_versions 1.26.0 4 "version differs"
check_versions invalid 3 "UNKNOWN"
run() { # $1=label $2=GL_MODE $3=SK_MODE [$4=target dir] ; sets REPORT, FLAGGED, CODE
  local target="${4:-$ROOT/tests/fixtures/scoped-npm}"
  rm -f "$WORK/out/"*
  GL_MODE="$2" SK_MODE="$3" SBP_OUTPUT_DIR="$WORK/out" PATH="$BIN:/usr/bin:/bin" \
    bash "$ROOT/scan-before-pull.sh" --path "$target" >/dev/null 2>&1
  CODE=$?; REPORT="$WORK/out/$(basename "$target")-SCAN-REPORT.md"
  FLAGGED="$WORK/out/$(basename "$target")-flagged-files.nul"
  [[ -f "$REPORT" ]] || { fail "$1" "no report (exit $CODE)"; return 1; }
}
section() { awk -v h="$1" '$0 ~ "^## "h {p=1; next} /^## / {p=0} p' "$REPORT"; }
gaps() { section "⚠ Scan incomplete"; }
expect() { # $1=label $2=section $3=must match $4=must NOT match $5=gap line that must (or with !, must not) be listed
  local s; s="$(section "$2")"
  if [[ -n "${5:-}" ]]; then
    if [[ "$5" == !* ]]; then gaps | grep -qE "${5#!}" && { fail "$1" "unexpected gap '${5#!}'"; gaps; return; }
    else gaps | grep -qE "$5" || { fail "$1" "gap '$5' not listed"; gaps; return; }; fi
  fi
  grep -qE "$3" <<<"$s" || { fail "$1" "'$3' missing from $2"; printf '%s\n' "$s" | head -12; return; }
  if [[ -n "${4:-}" ]] && grep -qE "$4" <<<"$s"; then fail "$1" "'$4' present in $2"; return; fi
  [[ "$CODE" -eq 3 ]] || { fail "$1" "exit $CODE, want 3"; return; }
  echo "ok   [$1]"
}
flagged() { # $1=label $2=path that must be in the flagged list
  tr '\0' '\n' < "$FLAGGED" | grep -qxF "$2" && echo "ok   [$1]" || { fail "$1" "$2 not in flagged list"; tr '\0' '\n' < "$FLAGGED"; }
}
NOGAP='!socket|gitleaks'

run gl-stdout-fail stdout-fail healthy && expect gl-stdout-fail "Tier 1c" 'ENGINE ERROR' '^clean$' 'gitleaks returned no usable report'
run gl-two-docs    two-docs    healthy && expect gl-two-docs    "Tier 1c" 'ENGINE ERROR' '^clean$' 'gitleaks returned no usable report'
run gl-findings    findings    healthy && expect gl-findings    "Tier 1c" '^package.json:3 generic-api-key$' '^clean$|sbp-gitleaks' "$NOGAP" \
  && flagged gl-findings-flagged "$ROOT/tests/fixtures/scoped-npm/package.json"
run sk-429-json    clean 429-json    && expect sk-429-json    "Tier 2c" 'hourly quota spent' 'unknown to Socket|Not found on the public registry' 'socket quota exhausted.*wait an hour'
run sk-429-stderr  clean 429-stderr  && expect sk-429-stderr  "Tier 2c" 'hourly quota spent' 'unknown to Socket|Not found on the public registry' 'socket quota exhausted.*wait an hour'
run sk-pending     clean pending     && expect sk-pending     "Tier 2c" 'not finished analysing 2' 'Not found on the public registry' '2 npm package\(s\) not yet analysed'
run sk-notfound    clean notfound    && expect sk-notfound    "Tier 2c" '1 scored' 'ENGINE ERROR' '1 npm package\(s\) unknown to Socket'
run sk-empty       clean empty       && expect sk-empty       "Tier 2c" 'no score and no reason' 'Not found on the public registry' 'socket gave no score for 2'
run sk-bad-score   clean bad-score   && expect sk-bad-score   "Tier 2c" 'no score and no reason' 'Not found on the public registry' 'socket gave no score for 2'
run sk-hi-unscored clean hi-unscored && expect sk-hi-unscored "Tier 2c" 'left-pad@1.3.0 .*malware' 'ENGINE ERROR|Not found' "$NOGAP"
run healthy        clean healthy     && expect healthy        "Tier 2c" '2 requested, 2 scored' 'ENGINE ERROR|Not found' "$NOGAP" \
  && expect healthy-1c "Tier 1c" '^clean$' 'ENGINE ERROR'

sizes() { tr '\n' ' ' < "$SK_CALLS.sizes" 2>/dev/null; }
rm -f "$SK_CALLS"*; run sk-batched clean per-name "$BIG" && expect sk-batched "Tier 2c" '25 requested, 25 scored' 'ENGINE ERROR|pendingScan|not finished' "$NOGAP" \
  && { [[ "$(sizes)" == "20 5 " ]] && echo "ok   [sk-batched-sizes]" || fail sk-batched-sizes "request sizes '$(sizes)', want '20 5'"; }
# Proves the stub models the bug: one 100-name request comes back all pending.
rm -f "$SK_CALLS"*; SBP_SOCKET_BATCH=100 run sk-one-big-batch clean per-name "$BIG" \
  && expect sk-one-big-batch "Tier 2c" 'not finished analysing 25' 'Not found' '25 npm package\(s\) not yet analysed'
rm -f "$SK_CALLS"*; run sk-quota-partial clean quota-after-1 "$BIG" \
  && expect sk-quota-partial "Tier 2c" '25 requested, 20 scored' 'Not found|no score and no reason' '5 npm package\(s\) not checked \(Socket refused' \
  && expect sk-quota-partial-gap "Tier 2c" 'hourly quota spent' 'Not found' 'socket quota exhausted' \
  && { [[ "$(section "Tier 2c" | grep -xE 'pkg-[0-9]+' | tr '\n' ' ')" == "pkg-21 pkg-22 pkg-23 pkg-24 pkg-25 " ]] && echo "ok   [sk-quota-partial-names]" \
       || fail sk-quota-partial-names "unchecked list is not exactly pkg-21..25"; }
rm -f "$SK_CALLS"*; SHORT_NAMES=1 run sk-short-names clean per-name "$BIG" \
  && expect sk-short-names "Tier 2c" 'could not write the npm name list \(25 expected, 1 written\)' 'scored' 'could not prepare the npm name list'

if [[ -n "$REAL_GL" ]]; then
  # A repo that tries to silence the real gitleaks. The key is assembled at runtime
  # so this test file itself holds nothing secret-shaped.
  R="$WORK/glrepo"; mkdir -p "$R"
  printf 'aws_key = "%s%s"\n' "AKIA" "Z7Q4M2LXW9RTP3KD" > "$R/app.py"
  printf '[allowlist]\npaths = [".*"]\n' > "$R/.gitleaks.toml"
  # Fingerprints for every path form the repo could guess, including where it sits.
  for pre in "" "$R/" "glrepo/"; do printf '%sapp.py:aws-access-token:1\n%sapp.py:generic-api-key:1\n' "$pre" "$pre"; done > "$R/.gitleaksignore"
  ln -sf "$REAL_GL" "$BIN/gitleaks"
  run gl-real-bypass x healthy "$R" && expect gl-real-bypass "Tier 1c" '^app.py:1 ' '^clean$' "$NOGAP" \
    && flagged gl-real-bypass-flagged "$R/app.py"
else
  echo "skip [gl-real-bypass]: gitleaks not installed"
fi

[[ "$FAILS" -eq 0 ]] && echo "all engine-failure checks passed" || { echo "$FAILS check(s) failed"; exit 1; }
