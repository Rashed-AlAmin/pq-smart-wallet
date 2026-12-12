# PQ-Bench results (local, phase 1)

Run 2026-12-13 with forge 1.10.1 (`7c15a1dd`, prebuilt), solc 0.8.30, optimizer on, 200 runs, `evm_version = prague`, via_ir off, on a local EVM with no network.
N = 10 keys per scheme, median reported with min–max. Raw data is in `report/raw/<scheme>.json`.
**Every measured scheme is listed. A scheme that fails a MUST gate case says so in the Gate column (GATE.md rule: never dropped silently).** The G7 failures do not affect the gas numbers, which come from valid, canonically encoded inputs. Mutation ledger: MUTANTS.md.

| Scheme | Gate | Verify exec, cold | Verify exec, warm | `validateUserOp`, cold | Sig calldata (2028 / 7623 floor) | Sig bytes | Key: in account / material | One-off key setup |
|---|---|---|---|---|---|---|---|---|
| ecdsa-k1 (baseline) | 16/16, KAT N/A | 4,331 (4,311–4,331) | 4,331 | 45,814 (45,790–45,834) | 1,028 / 2,570 | 65 | 64 / 64 B | — |
| ethfalcon @ `16df086` | 17/17, KAT 100/100 | 1,336,540 (1,335,858–1,338,023) | 1,334,040 | 1,387,326 (1,386,431–1,388,428) | 14,216 / 35,540 | 1,064 | 20 B pointer / 1,088 B | 295,005 gas (`setKey`, SSTORE2) |
| falcon-512 (NIST) @ `16df086` | 17/17, KAT 100/100 (NIST vectors) | 3,877,009 (3,622,432–3,878,479) | 3,874,509 | 3,927,600 (3,675,347–3,928,942) | 14,276 / 35,690 | 1,064 | 20 B pointer / 1,088 B | 295,113 gas |
| ethdilithium @ `06f38c1` | **16/17, G7 FAIL** (see FINDINGS.md); KAT 1/1 (upstream-generated only) | 4,837,479 (4,833,755–4,843,413) | 4,834,979 | 4,914,265 (4,907,527–4,917,068) | 38,516 / 96,290 | 2,420 | 20 B pointer / 22,400 B (expanded) | 4,847,770 gas |
| mldsa-44 (FIPS 204) @ `06f38c1` | **16/17, G7 FAIL** (see FINDINGS.md); KAT 3 tests / 24 vectors (incl. noble cross-impl.) | 8,252,688 (8,208,966–8,327,873) | 8,250,188 | 8,342,049 (8,283,238–8,518,268) | 38,408 / 96,020 | 2,420 | 20 B pointer / 22,400 B (expanded) | 4,848,082 gas |

Ratios against the baseline, derived from the rows above, for `validateUserOp`: ethfalcon ×30.3, falcon-512 ×85.7, ethdilithium ×107.3, mldsa-44 ×182.1. NIST Falcon costs ×2.8 ETHFALCON. The only difference is hash-to-point (SHAKE256 written in Solidity vs the native KECCAK256 opcode).

## How to read this
- **Verify exec** is the verifier call alone, with the cost of an identical call to a no-op verifier subtracted (cold: 3,692 to 3,881; warm: 1,164 to 1,255, depending on input size).
- **Cold vs warm.** ETHFALCON's 2,500-gas gap is the cold read of the SSTORE2 key pointer. ECDSA has no gap because `ecrecover` is a precompile and is always warm.
- **`validateUserOp`** is the full account call made by the EntryPoint, with the account, verifier and key storage all cold. That is what a single-op bundle pays for validation. It excludes the bundler's own transaction and the calldata.
- **Calldata** covers the signature bytes only. Under EIP-7623 a calldata-heavy tx pays the floor price when that is higher than execution + standard calldata, which it is NOT for ETHFALCON (the execution dominates), so the 2028 column applies there.

## ML-DSA keys are expanded
The ZKNox ML-DSA verifiers store the key pre-expanded (A-hat and t1 in NTT form, 22,400 B instead of the 1,312 B FIPS 204 key). That saves the ExpandA work on every verify but costs about 4.85M gas once to store. A verifier that expands on the fly would trade the other way. Rows say which form they use.

## Spread in falcon-512 (inferred, not yet verified)
NIST Falcon's verify gas varies by ~255k across the 10 signatures (3.62M–3.88M), while ETHFALCON varies by about 2k. A likely cause, NOT yet measured, is that SHAKE256 hash-to-point uses rejection sampling, so some salts need one more Keccak-f block, and one block in pure Solidity costs about that much. This is why we report median and min–max, not a single sample.

## Not comparable with upstream or press numbers
Upstream ETHFALCON reports ~1.4M for main (solc 0.8.25, 10,000 optimizer runs, cancun). Kohaku reports 1.69M for a hybrid ECDSA+ETHFALCON UserOp on Sepolia (whole tx, two signatures). Different settings and different scopes. See SURVEY.md.
