#!/bin/bash
# Usage: bash scripts/setup-reference.sh
# Unpacks the last Python CLI (tag python-final) into .reference and installs its
# pinned packages. The comparison suites check lh against it. Needs Python 3.12.
set -euo pipefail
cd "$(dirname "$0")/.."
commit=b0eccdf2ea84061781d15314956d44770803164d
python=${PYTHON:-python3}
"$python" -c 'import sys; sys.exit(sys.version_info[:2] != (3, 12))' ||
    { echo "error: Python 3.12 is needed; set PYTHON" >&2; exit 1; }
git cat-file -e "$commit^{commit}" 2>/dev/null ||
    git fetch -q --depth 1 https://github.com/rabesss/lighthouse-cli.git "$commit"
rm -rf .reference
mkdir .reference
git archive "$commit" lighthouse_cli | tar x -C .reference
"$python" -m pip install -q --upgrade --target /tmp/lh-ref-deps -r tests/requirements-reference.txt
"$python" -m pip install -q --upgrade --target /tmp/lh-ref-ws-deps -r tests/requirements-reference-ws.txt
echo "The reference is ready in .reference"
