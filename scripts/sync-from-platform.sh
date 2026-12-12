#!/usr/bin/env bash
# Refresh the verification bundle from a Kuvio platform checkout.
#
#   ./scripts/sync-from-platform.sh /path/to/kuvio [branch]
#
# Only the review scope is copied. Review `git diff` before pushing.
set -euo pipefail

SRC="${1:?usage: sync-from-platform.sh <path-to-kuvio> [branch]}"
BRANCH="${2:-$(git -C "$SRC" branch --show-current)}"
DEST="$(cd "$(dirname "$0")/.." && pwd)"
COMMIT="$(git -C "$SRC" rev-parse HEAD)"

copy() {
  local rel="$1"
  mkdir -p "$DEST/source/$(dirname "$rel")"
  cp "$SRC/$rel" "$DEST/source/$rel"
}

for f in "$SRC"/apps/api/internal/security/*.go; do copy "apps/api/internal/security/$(basename "$f")"; done
copy apps/api/internal/functions/executor.go
for f in "$SRC"/apps/api/internal/platform/authn/*.go; do copy "apps/api/internal/platform/authn/$(basename "$f")"; done
copy apps/provider/internal/agent/proof.go

cp "$SRC/scripts/verify-proof.py" "$DEST/verifier/verify-proof.py"
cp "$SRC/docs/threat-model.md" "$DEST/docs/threat-model.md"
cp "$SRC/docs/verification.md" "$DEST/docs/verification.md"
cp "$SRC/LICENSE" "$DEST/LICENSE"
cp "$SRC/SECURITY.md" "$DEST/SECURITY.md"

python3 - "$DEST/MANIFEST.md" "$COMMIT" "$BRANCH" <<'PY'
import sys, datetime
path, commit, branch = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path).read()
import re
text = re.sub(r'\*\*Source commit:\*\* .*', f'**Source commit:** {commit}', text)
text = re.sub(r'\*\*Source branch:\*\* .*', f'**Source branch:** {branch}', text)
text = re.sub(r'\*\*Generated:\*\* .*', f'**Generated:** {datetime.date.today().isoformat()}', text)
open(path, 'w').write(text)
PY

echo "synced from $COMMIT ($BRANCH)"
