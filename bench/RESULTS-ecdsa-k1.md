# ecdsa-k1 (baseline), local run

Measured 2026-12-13 with forge 1.10.1 (7c15a1dd), solc 0.8.30, optimizer 200, evm prague, via_ir off. N = 10 keys, median reported, raw data in `report/raw/ecdsa-k1.json`.
Gate: 16/16 pass, G5 KAT N/A (consensus precompile). Mutation ledger: see MUTANTS.md.

| Metric | Value |
|---|---|
| verify exec gas (net of noop call, cold = warm, since ecrecover is a precompile) | 4,254 (min 4,234) |
| validateUserOp gas, cold account + verifier + key storage | 45,375 (45,351–45,395) |
| sig calldata gas, EIP-2028 / EIP-7623 floor | 1,028 / 2,570 |
| pk / sig bytes | 64 / 65 |

The local numbers are preliminary until the report script builds the combined table.
