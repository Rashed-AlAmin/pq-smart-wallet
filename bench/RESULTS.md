# PQ-Bench results (local, phase 1)

Run 2026-12-13 with forge 1.10.1 (`7c15a1dd`, prebuilt), solc 0.8.30, optimizer on, 200 runs, `evm_version = prague`, via_ir off, on a local EVM with no network.
N = 10 keys per scheme, median reported with min–max. Raw data is in `report/raw/<scheme>.json`.
**Only schemes whose gate (GATE.md) passes at the pinned commit are listed.** Mutation ledger: MUTANTS.md.

| Scheme | Gate | Verify exec, cold | Verify exec, warm | `validateUserOp`, cold | Sig calldata (2028 / 7623 floor) | Sig bytes | Key: in account / material | One-off key setup |
|---|---|---|---|---|---|---|---|---|
| ecdsa-k1 (baseline) | 16/16, KAT N/A | 4,331 (4,311–4,331) | 4,331 | 45,814 (45,790–45,834) | 1,028 / 2,570 | 65 | 64 / 64 B | — |
| ethfalcon @ `16df086` | 17/17, KAT 100/100 | 1,336,540 (1,335,858–1,338,023) | 1,334,040 | 1,387,326 (1,386,431–1,388,428) | 14,216 / 35,540 | 1,064 | 20 B pointer / 1,088 B | 295,005 gas (`setKey`, SSTORE2) |

Ratios against the baseline (derived from the rows above): `validateUserOp` ×30.3, verify exec ×309, sig calldata ×13.8.

## How to read this
- **Verify exec** is the verifier call alone, with the cost of an identical call to a no-op verifier subtracted (cold: 3,692 to 3,881; warm: 1,164 to 1,255, depending on input size).
- **Cold vs warm.** ETHFALCON's 2,500-gas gap is the cold read of the SSTORE2 key pointer. ECDSA has no gap because `ecrecover` is a precompile and is always warm.
- **`validateUserOp`** is the full account call made by the EntryPoint, with the account, verifier and key storage all cold. That is what a single-op bundle pays for validation. It excludes the bundler's own transaction and the calldata.
- **Calldata** covers the signature bytes only. Under EIP-7623 a calldata-heavy tx pays the floor price when that is higher than execution + standard calldata, which it is NOT for ETHFALCON (the execution dominates), so the 2028 column applies there.

## Not comparable with upstream or press numbers
Upstream ETHFALCON reports ~1.4M for main (solc 0.8.25, 10,000 optimizer runs, cancun). Kohaku reports 1.69M for a hybrid ECDSA+ETHFALCON UserOp on Sepolia (whole tx, two signatures). Different settings and different scopes. See SURVEY.md.
