#!/usr/bin/env bash
# Regression: an engine that fails quietly must never read as "clean".
# Runs the scanner against tests/fixtures/scoped-npm with STUB engines on PATH, so it
# needs only bash, jq, git and python3: no real engines, no network, no Socket quota.
#
#   1. gitleaks exits 1 with an empty report (8.30.1 failing to open /dev/stdout,
#      found 2026-12-17 on Paperclip) → ENGINE ERROR, never "clean".
#   2. gitleaks writes real findings to the report file → findings listed.
#   3. Socket HTTP 429 in the JSON body → "quota exhausted", not "unknown to Socket".
#   4. Socket 429 on stderr with unscored rows (Paperclip, 2026-12-18) → same.
#   5. Socket answers ok with nothing scored, no error text → ENGINE ERROR.
#   6. gitleaks writes two JSON documents → ENGINE ERROR (count must be one array).
#   7. Socket rows with a malformed score ({}) do not count as scored.
#   8. Healthy gitleaks + Socket → "clean" and "2 scored", no false ENGINE ERROR.
# Other engines are stubbed to fail, so every run exits 3; each failure case is
# therefore proven by its OWN gap line in the report's "Scan incomplete" list.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
BIN="$WORK/bin"; mkdir -p "$BIN" "$WORK/out"
for t in jq git python3; do ln -s "$(command -v "$t")" "$BIN/$t"; done

stub() { printf '#!/usr/bin/env bash\n%s\n' "$2" > "$BIN/$1"; chmod +x "$BIN/$1"; }
# Engines this test does not exercise: report a version, then fail (each is its own gap).
for t in skill-scanner skillspector trivy; do stub "$t" '[[ "${1:-}" == "--version" || "${1:-}" == "version" ]] && { echo "0.0.1"; exit 0; }; exit 2'; done

stub gitleaks '
[[ "${1:-}" == "version" ]] && { echo "8.30.1"; exit 0; }
rp=""; while [[ $# -gt 0 ]]; do [[ "$1" == "--report-path" ]] && rp="$2"; shift; done
case "$GL_MODE" in
  stdout-fail) echo "FTL Report path is not writable: /dev/stdout error=\"open /dev/stdout: permission denied\"" >&2; exit 1 ;;
  findings)    printf "[{\"File\":\"package.json\",\"StartLine\":3,\"RuleID\":\"generic-api-key\"}]" > "$rp"; exit 1 ;;
  clean)       printf "[]" > "$rp"; exit 0 ;;
  two-docs)    printf "[] []" > "$rp"; exit 0 ;;
esac'

Q="Socket API POST request failed (429): Too Many Requests (reason: Insufficient quota for API route. Requires 100, but token has only 56.)"
stub socket "
[[ \"\${1:-}\" == \"--version\" ]] && { echo 1.1.102; exit 0; }
case \"\$SK_MODE\" in
  429-json)   echo '{\"ok\":false,\"message\":\"Socket API error\",\"cause\":\"$Q\"}'; exit 1 ;;
  429-stderr) echo '$Q' >&2; echo '{\"ok\":true,\"data\":[{\"name\":\"node\",\"namespace\":\"@types\",\"score\":null}]}'; exit 0 ;;
  empty)      echo '{\"ok\":true,\"data\":[]}'; exit 0 ;;
  bad-score)  echo '{\"ok\":true,\"data\":[{\"name\":\"left-pad\",\"score\":{}},{\"name\":\"node\",\"namespace\":\"@types\",\"score\":{}}]}'; exit 0 ;;
  healthy)    echo '{\"ok\":true,\"data\":[{\"name\":\"left-pad\",\"version\":\"1.3.0\",\"score\":{\"supplyChain\":0.9},\"alerts\":[]},{\"name\":\"node\",\"namespace\":\"@types\",\"version\":\"22.0.0\",\"score\":{\"supplyChain\":0.95},\"alerts\":[]}]}'; exit 0 ;;
esac"

FAILS=0
run() { # $1=label $2=GL_MODE $3=SK_MODE ; sets REPORT and CODE
  rm -f "$WORK/out/"*
  GL_MODE="$2" SK_MODE="$3" SBP_OUTPUT_DIR="$WORK/out" PATH="$BIN:/usr/bin:/bin" \
    bash "$ROOT/scan-before-pull.sh" --path "$ROOT/tests/fixtures/scoped-npm" >/dev/null 2>&1
  CODE=$?; REPORT="$WORK/out/scoped-npm-SCAN-REPORT.md"
  [[ -f "$REPORT" ]] || { echo "FAIL [$1]: no report (exit $CODE)"; FAILS=$((FAILS+1)); return 1; }
}
section() { awk -v h="$1" '$0 ~ "^## "h {p=1; next} /^## / {p=0} p' "$REPORT"; }
gaps() { section "⚠ Scan incomplete"; }
expect() { # $1=label $2=section $3=must match $4=must NOT match $5=gap line that must (or with !, must not) be listed
  local s; s="$(section "$2")"
  if [[ -n "${5:-}" ]]; then
    if [[ "$5" == !* ]]; then gaps | grep -qE "${5#!}" && { echo "FAIL [$1]: unexpected gap '${5#!}'"; FAILS=$((FAILS+1)); return; }
    else gaps | grep -qE "$5" || { echo "FAIL [$1]: gap '$5' not listed"; gaps; FAILS=$((FAILS+1)); return; }; fi
  fi
  if ! grep -qE "$3" <<<"$s"; then echo "FAIL [$1]: '$3' missing from $2"; printf '%s\n' "$s" | head -12; FAILS=$((FAILS+1)); return; fi
  if [[ -n "${4:-}" ]] && grep -qE "$4" <<<"$s"; then echo "FAIL [$1]: '$4' present in $2"; FAILS=$((FAILS+1)); return; fi
  [[ "$CODE" -eq 3 ]] || { echo "FAIL [$1]: exit $CODE, want 3"; FAILS=$((FAILS+1)); return; }
  echo "ok   [$1]"
}

run gl-stdout-fail stdout-fail healthy && expect gl-stdout-fail "Tier 1c" 'ENGINE ERROR' '^clean$' 'gitleaks returned no usable report'
run gl-two-docs    two-docs    healthy && expect gl-two-docs    "Tier 1c" 'ENGINE ERROR' '^clean$' 'gitleaks returned no usable report'
run gl-findings    findings    healthy && expect gl-findings    "Tier 1c" 'package.json:3 generic-api-key' '^clean$' '!gitleaks'
run sk-429-json    clean       429-json   && expect sk-429-json   "Tier 2c" 'quota exhausted' 'unknown to Socket|Not found on the public registry' 'socket quota exhausted'
run sk-429-stderr  clean       429-stderr && expect sk-429-stderr "Tier 2c" 'quota exhausted' 'unknown to Socket|Not found on the public registry' 'socket quota exhausted'
run sk-empty       clean       empty      && expect sk-empty      "Tier 2c" 'scored 0 of 2' 'Not found on the public registry' 'socket scored 0 of 2'
run sk-bad-score   clean       bad-score  && expect sk-bad-score  "Tier 2c" 'scored 0 of 2' 'Not found on the public registry' 'socket scored 0 of 2'
run healthy        clean       healthy    && expect healthy       "Tier 2c" '2 requested, 2 scored' 'ENGINE ERROR|Not found' '!socket|gitleaks'
expect healthy-1c "Tier 1c" '^clean$' 'ENGINE ERROR'

[[ "$FAILS" -eq 0 ]] && echo "all engine-failure checks passed" || { echo "$FAILS check(s) failed"; exit 1; }
