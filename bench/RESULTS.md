# PQ-Bench results (local, phase 1)

Run 2026-12-13 with forge 1.10.1 (`7c15a1dd`, prebuilt), solc 0.8.30, optimizer on, 200 runs, `evm_version = prague`, via_ir off, on a local EVM with no network.
N = 10 keys per scheme, median reported with min–max. Raw data is in `report/raw/<scheme>.json`.
**Every measured scheme is listed. A scheme that fails a MUST gate case says so in the Gate column (GATE.md rule: never dropped silently).** The ML-DSA rows were re-run on 2026-12-14 at ETHDILITHIUM `f04d3ed`, which includes the upstream fix for F-1 ([#46](https://github.com/ZKNoxHQ/ETHDILITHIUM/pull/46)): G7 now passes, and the length check costs +23 gas per call. At the earlier pin `06f38c1` both rows failed G7 (16/17). Mutation ledger: MUTANTS.md.

| Scheme | Gate | Verify exec, cold | Verify exec, warm | `validateUserOp`, cold | Sig calldata (2028 / 7623 floor) | Sig bytes | Key: in account / material | One-off key setup |
|---|---|---|---|---|---|---|---|---|
| ecdsa-k1 (baseline) | 16/16, KAT N/A | 4,331 (4,311–4,331) | 4,331 | 45,814 (45,790–45,834) | 1,028 / 2,570 | 65 | 64 / 64 B | — |
| ethfalcon @ `16df086` | 17/17, KAT 100/100 | 1,336,540 (1,335,858–1,338,023) | 1,334,040 | 1,387,326 (1,386,431–1,388,428) | 14,216 / 35,540 | 1,064 | 20 B pointer / 1,088 B | 295,005 gas (`setKey`, SSTORE2) |
| falcon-512 (NIST) @ `16df086` | 17/17, KAT 100/100 (NIST vectors) | 3,877,009 (3,622,432–3,878,479) | 3,874,509 | 3,927,600 (3,675,347–3,928,942) | 14,276 / 35,690 | 1,064 | 20 B pointer / 1,088 B | 295,113 gas |
| ethdilithium @ `f04d3ed` | 17/17, KAT 1/1 (upstream-generated only) | 4,837,502 (4,833,778–4,843,436) | 4,835,002 | 4,914,288 (4,907,550–4,917,091) | 38,516 / 96,290 | 2,420 | 20 B pointer / 22,400 B (expanded) | 4,847,770 gas |
| mldsa-44 (FIPS 204) @ `f04d3ed` | 17/17, KAT 3 tests / 24 vectors (incl. noble cross-impl.) | 8,252,711 (8,208,989–8,327,896) | 8,250,211 | 8,342,072 (8,283,261–8,518,291) | 38,408 / 96,020 | 2,420 | 20 B pointer / 22,400 B (expanded) | 4,848,082 gas |

Ratios against the baseline, derived from the rows above, for `validateUserOp`: ethfalcon ×30.3, falcon-512 ×85.7, ethdilithium ×107.3, mldsa-44 ×182.1. NIST Falcon costs ×2.8 ETHFALCON. The only difference is hash-to-point (SHAKE256 written in Solidity vs the native KECCAK256 opcode).

## PQDelegate7702 (EIP-7702 killswitch), with ETHFALCON
Gate D0–D16: 28/28 pass, and 21/21 delegate mutants are caught (MUTANTS.md; DM9 needed a new D3 case on 2026-12-14). `validateUserOp` cold: **HYBRID (ECDSA + PQ) 1,407,607**, **PQ_ONLY 1,402,907** gas, from `report/raw/delegate7702.json` (signature-dependent within about ±2k). That is 15,581–20,281 above the plain ETHFALCON 4337 account (1,387,326): the extra ECDSA check, two-part signature decoding, namespaced storage, one EXTCODEHASH check of the pinned verifier, and (since blind review 3) the allow-list re-check, which adds +283 gas. **Feature-frozen.**

## How to read this
- **Verify exec** is the verifier call alone, with the cost of an identical call to a no-op verifier subtracted (cold: 3,692 to 3,881; warm: 1,164 to 1,255, depending on input size).
- **Cold vs warm.** ETHFALCON's 2,500-gas gap is the cold read of the SSTORE2 key pointer. ECDSA has no gap because `ecrecover` is a precompile and is always warm.
- **`validateUserOp`** is the full account call made by the EntryPoint, with the account, verifier and key storage all cold. That is what a single-op bundle pays for validation. It excludes the bundler's own transaction and the calldata.
- **Calldata** covers the signature bytes only. Under EIP-7623 a calldata-heavy tx pays the floor price when that is higher than execution + standard calldata, which it is NOT for ETHFALCON (the execution dominates), so the 2028 column applies there.

## ML-DSA keys are expanded
The ZKNox ML-DSA verifiers store the key pre-expanded (A-hat and t1 in NTT form, 22,400 B instead of the 1,312 B FIPS 204 key). That saves the ExpandA work on every verify but costs about 4.85M gas once to store. A verifier that expands on the fly would trade the other way. Rows say which form they use.

## Spread in falcon-512 (measured)
NIST Falcon's verify gas is bimodal. It depends on how many 136-byte SHAKE256 blocks hash-to-point must squeeze for that signature's salt: 8 blocks give 544 two-byte samples, and a 9th is needed when more than 32 of them are rejected (each sample is accepted with probability 5q/2^16 ≈ 0.938).
Probe (`bench/test/probes/Falcon512Variance.t.sol` + `bench/probes/falcon_blocks.py`, 30 signatures by key 0, the block count computed independently from each salt):

| SHAKE blocks | sigs | cold verify gas, min–max | mean |
|---|---|---|---|
| 8 | 15 | 3,625,088 – 3,628,518 | 3,627,407 |
| 9 | 15 | 3,880,400 – 3,883,585 | 3,881,543 |

The groups do not overlap, and one extra block adds 254,136 gas on average, which is the cost of one Keccak-f[1600] permutation written in Solidity. ETHFALCON runs the same rejection loop on the native KECCAK256 opcode, so its spread is only ~2k. Consequence: a wallet must budget Falcon-512 verification for the 9-block case (~3.88M), not the median.

## Not comparable with upstream or press numbers
Upstream ETHFALCON reports ~1.4M for main (solc 0.8.25, 10,000 optimizer runs, cancun). Kohaku reports 1.69M for a hybrid ECDSA+ETHFALCON UserOp on Sepolia (whole tx, two signatures). Different settings and different scopes. See SURVEY.md.
