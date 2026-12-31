#!/usr/bin/env bash
# Apply the reference fix for SAFEVM.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$HERE/../environment/safevm"
cd "$REPO"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git apply "$HERE/reference.patch"
else
  git apply "$HERE/reference.patch"
fi
echo "SAFEVM reference patch applied."

