#!/bin/sh
# Smoke the local UltraProbe image. No registry push.
# Scans run with --network none. Known-bad fixtures must exit 1; benign must exit 0.
set -eu

image="${1:-ultraprobe:local}"
root="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"

scan() {
  fixture="$1"
  docker run --rm --network none \
    -v "$root/tests/fixtures/supply/$fixture:/scan:ro" \
    "$image" supply /scan --external --fail-on-adapter-error --lang en -o json
}

expect() {
  fixture="$1"
  want="$2"
  set +e
  scan "$fixture" >/tmp/ultraprobe-smoke.json 2>/tmp/ultraprobe-smoke.err
  got=$?
  set -e
  if [ "$got" -ne "$want" ]; then
    echo "smoke failed: $fixture exited $got, expected $want" >&2
    cat /tmp/ultraprobe-smoke.err >&2 || true
    cat /tmp/ultraprobe-smoke.json >&2 || true
    exit 1
  fi
  echo "smoke ok: $fixture exit $got"
}

expect_source() {
  fixture="$1"
  source="$2"
  set +e
  scan "$fixture" >/tmp/ultraprobe-smoke.json 2>/tmp/ultraprobe-smoke.err
  set -e
  python3 -c '
import json, sys
report = json.load(open("/tmp/ultraprobe-smoke.json"))
source = sys.argv[1]
hit = next((s for s in report["sources"] if s["source"] == source), None)
if not hit or hit.get("status") != "ran":
    raise SystemExit(f"{source} did not run: {hit}")
' "$source"
  echo "smoke ok: $fixture ran $source"
}

expect benign-skill 0
expect benign-npm 0
expect gaps/base64-shell 1
expect gaps/mcp-device 1
expect hook-npm 1
expect mcp-tools 1
expect_source benign-skill skillspector
expect_source benign-skill atr
expect_source mcp-tools mcp-scanner
expect_source mcp-tools atr
