#!/usr/bin/env bash
# Regression check for the orjson security floors in packages/python/pyproject.toml.
#
# The package requires Python >=3.11 and must never resolve an orjson-backed langsmith
# (<=0.16.10) or langgraph-sdk (<=0.4.15). Each extra is checked on its own so
# one extra's floor can't mask another's removal:
#   - forcing an old version must make resolution FAIL with a conflict, and
#   - a fresh resolve must not install orjson at all.
#
# Usage: scripts/check_orjson_floors.sh   (run with the target python on PATH)
set -euo pipefail

cd "$(dirname "$0")/../packages/python"
PY=${PYTHON:-python}
"$PY" -c 'import sys; assert sys.version_info >= (3, 11), "package requires Python >=3.11"'

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0

resolve() { # <spec> [extra requirement...] -> writes $work/report.json, returns pip's status
  "$PY" -m pip install --dry-run --ignore-installed --quiet --disable-pip-version-check \
    --report "$work/report.json" "$@" >"$work/out.txt" 2>&1
}

must_conflict() { # <spec> <pin>
  if resolve "$1" "$2"; then
    echo "FAIL: '$1' resolved with '$2' (security floor missing)"; fail=1
  elif grep -qiE 'conflict|ResolutionImpossible' "$work/out.txt"; then
    echo "ok:   '$1' rejects '$2'"
  else
    echo "FAIL: '$1' + '$2' failed for a reason other than a version conflict:"; cat "$work/out.txt"; fail=1
  fi
}

must_not_install_orjson() { # <spec>
  if ! resolve "$1"; then
    echo "FAIL: '$1' did not resolve:"; cat "$work/out.txt"; fail=1; return
  fi
  if "$PY" -c 'import json,sys; sys.exit(any(i["metadata"]["name"].lower()=="orjson" for i in json.load(open(sys.argv[1]))["install"]))' "$work/report.json"; then
    echo "ok:   '$1' installs no orjson"
  else
    echo "FAIL: '$1' would install orjson"; fail=1
  fi
}

must_conflict "." "langsmith==0.16.10"
must_conflict ".[langgraph]" "langgraph-sdk==0.4.15"
must_conflict ".[agent]" "langgraph-sdk==0.4.15"
must_conflict ".[dev]" "langgraph-sdk==0.4.15"

must_not_install_orjson "."
must_not_install_orjson ".[langgraph]"
must_not_install_orjson ".[agent]"
must_not_install_orjson ".[dev]"

exit "$fail"
