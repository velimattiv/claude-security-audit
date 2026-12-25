#!/usr/bin/env bash
# Checks on how the skill calls external scanners. Offline.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
bad() { echo "FAIL: $*" >&2; exit 1; }

# TruffleHog updates itself at startup. A failed update once deleted the
# installed binary in the middle of an audit.
calls="$(grep -rnE 'trufflehog +(--[a-z-]+ +)*(git|filesystem|github|gitlab|docker) ' \
  scripts skills docs/V2-SCOPE.md docs/ci-examples || true)"
[ -n "$calls" ] || bad "no TruffleHog call found; this check has nothing to test"
missing="$(printf '%s\n' "$calls" | grep -v -- '--no-update' || true)"
[ -z "$missing" ] || bad "TruffleHog call without --no-update:
$missing"
echo "PASS: every TruffleHog call disables self-update"
