#!/usr/bin/env bash
# G5: run an upstream scheme's OWN KAT tests, unmodified, inside its submodule, under PQ-Bench's compiler pins.
# Writes bench/report/raw/<scheme>-kat.json, which the scheme's G5 gate case reads (pass + upstream commit).
# Usage: bench/kat.sh <ethfalcon|falcon-512|mldsa-44|ethdilithium>
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
scheme="$1"
# match: forge --match-path / --match-test regexes. what: honest description of what the vectors are.
case "$scheme" in
  ethfalcon)   dir=lib/ETHFALCON;   mpath='test/ethfalcon_KAT_file.t.sol'; mtest='test_verifyAllKATVectors'
               what='100 ETHFALCON KAT vectors (upstream-generated, Keccak variant)' ;;
  falcon-512)  dir=lib/ETHFALCON;   mpath='test/falcon_KAT_file.t.sol'; mtest='test_verifyAllKATVectors'
               what='100 NIST Falcon-512 KAT vectors (falcon512-KAT.rsp)' ;;
  mldsa-44)    dir=lib/ETHDILITHIUM; mpath='test/{dilithiumKATS,dilithium44_vectors}.t.sol'; mtest='testVerify|testJsKeyHelperVectors|testInterfaceSelector'
               what='1 upstream-generated vector + JS/noble cross-implementation vectors (valid and must-reject)' ;;
  ethdilithium) dir=lib/ETHDILITHIUM; mpath='test/ethdilithiumKAT.t.sol'; mtest='testVerify'
               what='1 upstream-generated vector only (no independent implementation exists for this variant)' ;;
  *) echo "no KAT runner for $scheme" >&2; exit 2 ;;
esac
cd "$ROOT/$dir"
commit=$(git rev-parse HEAD)
log=$(mktemp -p "$ROOT/bench/report/raw" kat.XXXX)
trap 'rm -f "$log"' EXIT
set +e
FOUNDRY_SOLC_VERSION=0.8.30 FOUNDRY_EVM_VERSION=prague FOUNDRY_OPTIMIZER=true FOUNDRY_OPTIMIZER_RUNS=200 \
FOUNDRY_OUT="$ROOT/out/kat-$scheme" FOUNDRY_CACHE_PATH="$ROOT/cache/kat-$scheme" \
  "$HOME/.foundry/bin/forge" test --match-path "$mpath" --match-test "$mtest" -j 1 -vv >"$log" 2>&1
rc=$?
set -e
tests_passed=$(grep -oE '[0-9]+ tests passed, 0 failed' "$log" | tail -1 | awk '{print $1}' || true)
tests_failed=$(grep -oE 'tests passed, [0-9]+ failed' "$log" | tail -1 | awk '{print $3}' || true)
# vectors: Falcon runners print "Passed: X / Y"; the JS vector runner prints "vectors: N valid: V"
vectors=$(grep -oE 'Passed: [0-9]+ / [0-9]+' "$log" | tail -1 | awk '{print $2}' || true)
[ -z "$vectors" ] && vectors=$(grep -oE 'vectors: [0-9]+' "$log" | tail -1 | awk '{print $2}' || true)
[ -z "$vectors" ] && vectors=${tests_passed:-0}
result=fail; [ "$rc" -eq 0 ] && [ -n "$tests_passed" ] && [ "${tests_failed:-1}" = 0 ] && result=pass
printf '{"scheme":"%s","result":"%s","tests_passed":%s,"vectors_passed":%s,"what":"%s","upstream_commit":"%s","match_path":"%s","match_test":"%s","solc":"0.8.30","evm":"prague","optimizer_runs":200}\n' \
  "$scheme" "$result" "${tests_passed:-0}" "$vectors" "$what" "$commit" "$mpath" "$mtest" > "$ROOT/bench/report/raw/$scheme-kat.json"
grep -E "^\[(PASS|FAIL)|Suite result|vectors:|Passed:|Error" "$log" | head -12 || true
[ "$result" = pass ] || tail -30 "$log"
rm -f "$log"
if git ls-files --error-unmatch foundry.lock >/dev/null 2>&1; then git checkout -- foundry.lock; else rm -f foundry.lock; fi   # keep the submodule pristine
rm -rf "$ROOT/out/kat-$scheme" "$ROOT/cache/kat-$scheme"
cat "$ROOT/bench/report/raw/$scheme-kat.json"
[ "$result" = pass ]
