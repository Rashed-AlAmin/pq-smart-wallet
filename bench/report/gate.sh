#!/usr/bin/env bash
# Run the full gate (all schemes + delegate) and record per-suite results in bench/report/raw/gate.json.
# Needs: bench/kat.sh run for each PQ scheme first (G5 reads those results).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$ROOT"
out=$(mktemp -p bench/report/raw gate.XXXX); trap 'rm -f "$out"' EXIT
FOUNDRY_PROFILE=bench "$HOME/.foundry/bin/forge" test -j 1 --no-match-path 'bench/test/mutants/*' --json > "$out" || true
.venv/bin/python -I - "$out" "$ROOT" <<'PY'
import json, subprocess, sys, datetime
data = json.load(open(sys.argv[1]))
suites = {}
for path, suite in data.items():
    name = path.split(":")[-1]
    res = suite["test_results"]
    st = lambda s: sorted(t.split("(")[0] for t, r in res.items() if r["status"] == s)
    suites[name] = {"passed": len(st("Success")), "failed": st("Failure"), "skipped": st("Skipped"), "total": len(res)}
commit = subprocess.run(["git", "-C", sys.argv[2], "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
forge = subprocess.run([__import__("os").path.expanduser("~/.foundry/bin/forge"), "--version"], capture_output=True, text=True).stdout.splitlines()[0]
json.dump({"date": datetime.date.today().isoformat(), "commit": commit, "forge": forge, "suites": suites},
          open(f"{sys.argv[2]}/bench/report/raw/gate.json", "w"), indent=1, sort_keys=True)
for k, v in sorted(suites.items()):
    print(f"{k:22} {v['passed']}/{v['total']}  failed={v['failed']}  skipped={v['skipped']}")
PY
