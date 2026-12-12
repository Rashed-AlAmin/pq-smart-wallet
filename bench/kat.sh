#!/usr/bin/env bash
# G5: run an upstream scheme's OWN KAT test, unmodified, inside its submodule, under PQ-Bench's compiler pins.
# Writes bench/report/raw/<scheme>-kat.json, which the scheme's G5 gate case reads.
# Usage: bench/kat.sh ethfalcon
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
scheme="$1"
case "$scheme" in
  ethfalcon) dir=lib/ETHFALCON; test_path=test/ethfalcon_KAT_file.t.sol; test_name=test_verifyAllKATVectors ;;
  falcon-512) dir=lib/ETHFALCON; test_path=test/falcon_KAT_file.t.sol; test_name=test_verifyAllKATVectors ;;
  *) echo "no KAT runner for $scheme" >&2; exit 2 ;;
esac
cd "$ROOT/$dir"
commit=$(git rev-parse HEAD)
log=$(mktemp -p "$ROOT/bench/report/raw" kat.XXXX)
set +e
FOUNDRY_SOLC_VERSION=0.8.30 FOUNDRY_EVM_VERSION=prague FOUNDRY_OPTIMIZER=true FOUNDRY_OPTIMIZER_RUNS=200 \
FOUNDRY_OUT="$ROOT/out/kat-$scheme" FOUNDRY_CACHE_PATH="$ROOT/cache/kat-$scheme" \
  "$HOME/.foundry/bin/forge" test --match-path "$test_path" --match-test "$test_name" -vv >"$log" 2>&1
rc=$?
set -e
passed=$(grep -oE 'Passed: [0-9]+ / [0-9]+' "$log" | tail -1 | awk '{print $2}')
total=$(grep -oE 'Passed: [0-9]+ / [0-9]+' "$log" | tail -1 | awk '{print $4}')
result=fail; [ "$rc" -eq 0 ] && [ -n "$passed" ] && [ "$passed" = "$total" ] && result=pass
printf '{"scheme":"%s","result":"%s","vectors_passed":%s,"vectors_total":%s,"upstream_commit":"%s","test":"%s::%s","solc":"0.8.30","evm":"prague","optimizer_runs":200}\n' \
  "$scheme" "$result" "${passed:-0}" "${total:-0}" "$commit" "$test_path" "$test_name" > "$ROOT/bench/report/raw/$scheme-kat.json"
tail -5 "$log"; rm -f "$log"
git checkout -- foundry.lock 2>/dev/null || true   # forge rewrites the upstream lockfile; keep the submodule pristine
rm -rf "$ROOT/out/kat-$scheme" "$ROOT/cache/kat-$scheme"
cat "$ROOT/bench/report/raw/$scheme-kat.json"
[ "$result" = pass ]
