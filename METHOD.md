# METHOD: how PQ-Bench measures

Status: phase 1 running. ecdsa-k1, ethfalcon, falcon-512, ethdilithium and mldsa-44 are measured (bench/RESULTS.md). See "Changes from the design" at the end. Every number this project publishes must come from a run of this harness at a pinned commit. Numbers quoted from other projects stay in SURVEY.md and are labelled "as reported".

## 1. Question

What does it cost **on Ethereum today, with no new precompiles**, for a smart account to authorise one transaction with each signature scheme? The answer should be measured the same way for every scheme, so the rows are comparable.

## 2. Schemes under test

| ID | Scheme | Source (pinned) | Licence | v1 status |
|---|---|---|---|---|
| `ecdsa-k1` | secp256k1 ECDSA via `ecrecover` | EVM precompile 0x01 (baseline) | n/a | measured |
| `p256` | secp256r1 via RIP-7212 / EIP-7951 precompile 0x100 | precompile | n/a | **not measured in v1** |
| `falcon-512` | Falcon-512, NIST (SHAKE256) | ZKNoxHQ/ETHFALCON | MIT | measured |
| `ethfalcon` | Falcon-512, Keccak-based (EVM-friendly) | ZKNoxHQ/ETHFALCON | MIT | measured |
| `mldsa-44` | ML-DSA-44 (FIPS 204) | ZKNoxHQ/ETHDILITHIUM | MIT | measured |
| `ethdilithium` | ML-DSA, Keccak-based variant | ZKNoxHQ/ETHDILITHIUM | MIT | measured |
| `shrincs` | hash-based (SPHINCS-family) | ZKNoxHQ/ethshrincs | MIT (repo metadata) | **not measured in v1** |

**WOTS+: future work.** On 2026-12-13 no permissively licensed Solidity WOTS+ verifier was found. QVault and quip `hashsigs-solidity` are both AGPL-3.0. We do not write our own (the project adds no new cryptography). `shrincs` is the hash-based row instead.

Pinned commits, as seen 2026-12-13 by `git ls-remote` (the lockfile `bench/pins.toml` is the source of truth once it exists):

| Repo | Ref | Commit |
|---|---|---|
| ZKNoxHQ/ETHFALCON | HEAD (main) | `16df086603d3eba46ca2136a52cafec2b4f99c09` |
| ZKNoxHQ/ETHFALCON | exp/pq-verifier-gas | `e531f679ac7da5c91001e76048b56896925d3cbf` |
| ZKNoxHQ/ETHDILITHIUM | main, with the F-1 fix ([#46](https://github.com/ZKNoxHQ/ETHDILITHIUM/pull/46)) | `f04d3ed5d9271a3bd4d62fd5e25e38116abc07c3` (was `06f38c1` until 2026-12-14) |
| ZKNoxHQ/ETHDILITHIUM | perf/dot-kernels | `ec2f7e61c1f130da920994ff344a7d5c14a79469` |
| ZKNoxHQ/ethshrincs | HEAD (not used in v1) | `f54588265114e5918b48938ddc286a9395ed5284` |
| ethereum/kohaku | HEAD (reference only, not imported) | `80ab3b587178514f931dc367f341c73da928410b` |

**Main vs experimental branches.** The headline table uses **main** (what upstream calls its release line). Experimental branches go in a separate, labelled table, because their reported numbers are 3–8× lower and mixing the two is exactly the unfairness this project exists to fix.

Toolchain to pin at first run: Foundry stable via prebuilt `foundryup` (exact version and commit recorded in `pins.toml`), solc `0.8.30`, `optimizer = true`, `optimizer_runs = 200`, `via_ir` as required by each upstream (recorded per row), and `evm_version = prague`.

## 3. What we measure (per scheme)

Each run reports four columns. None of them is ever summed silently.

1. **`verify_exec`**: execution gas of the verifier call alone. It is measured as `gasleft()` before and after a call into the verifier from a thin harness contract, minus the measured cost of an empty call to the same harness (subtracting the overhead). The key is already deployed/stored, and the cold or warm state is stated (see 4).
2. **`calldata`**: intrinsic calldata gas for the signature plus anything else passed per transaction, computed from bytes under the active rules (EIP-2028 4/16, and the EIP-7623 floor of 10/40 per token when it applies). We report the formula's output and the byte count.
3. **`validate_userop`**: gas used by `validateUserOp` in a minimal ERC-4337 v0.7 account (our `PQAccount`, identical across schemes except for the verifier address), called through the canonical EntryPoint v0.7 in a local fork. This gives the real per-UserOp cost a wallet pays, minus the bundler's own ECDSA tx.
4. **`sizes`**: public-key bytes, signature bytes, and the per-key one-off storage/deploy cost, reported **separately** as setup cost, never folded into per-tx numbers.

Also recorded: whether the verifier needs a precomputed or expanded key (setup cost), and whether it passes the upstream KAT vectors at the pinned commit (a correctness gate, see 5).

## 4. Fairness rules

1. Same harness, same compiler settings, same EVM version, same machine run, for every row.
2. **Cold and warm reported separately** (EIP-2929). Cold = first access to the verifier and key storage in the tx. Headline = cold, because that is what a single wallet tx pays.
3. Same message for every scheme: a fixed 32-byte digest (the UserOp hash) signed by the scheme's own off-chain reference signer. Inputs are fixed seeds stored in `bench/vectors/`.
4. Each measurement runs ≥10 times with different valid signatures. We report the median and the min–max. Lattice verifiers vary by signature, so a single sample is not reported.
5. **Correctness gate before gas.** A row is published only if (a) a valid signature passes, (b) a 1-bit-flipped signature fails, (c) a valid signature for a different digest fails, and (d) the upstream KAT vectors pass. A verifier that accepts everything would otherwise "win".
6. No hand-tuning of any one scheme. We use upstream code as-is at the pinned commit, and adapter contracts contain no crypto.
7. Every table row links to the commit, the command, and the raw JSON output.
8. Self-reported numbers from other projects are never put in the same table as ours.

## 5. Harness layout (planned)

```
bench/
  pins.toml          # repo, commit, licence, compiler flags per scheme
  vectors/           # fixed keys/sigs per scheme (generated by upstream signers)
  src/Harness.sol    # thin caller: gasleft() deltas, empty-call baseline
  src/adapters/      # one ERC-7913-style adapter per scheme (no crypto)
  test/Bench.t.sol   # correctness gate + gas runs; writes JSON
  report/            # make-table script: JSON -> RESULTS.md + results.csv
contracts/
  PQAccount.sol      # minimal ERC-4337 v0.7 account (validateUserOp -> verifier)
  PQDelegate7702.sol # EIP-7702 delegate with ECDSA→PQ killswitch (see §6)
demo/                # static page: sign with PQ key, send to Sepolia, show gas vs ECDSA
```

Dependencies are git submodules at pinned commits (no npm crypto). Build artefacts and `cache/` are git-ignored and deleted after each run (RAM/disk rule).

## 6. The 7702 killswitch delegate (scope note)

The delegate the EOA points to via EIP-7702 holds `pqPubKey` in namespaced storage (ERC-7201, to avoid collisions with any earlier delegate). It has three modes:
- `HYBRID`: needs ECDSA **and** PQ (default after setup).
- `PQ_ONLY`: the killswitch has been flipped, and calls authorised by ECDSA alone revert.
- Setup: a `setPQKey` call needs an ECDSA signature plus proof of the PQ key (a PQ signature over the key-binding message).

**Known limit, stated up front:** under EIP-7702 the EOA's secp256k1 key can still sign a new delegation (a type-4 tx) or a plain tx, which bypasses the delegate. Real PQ safety for an EOA needs the protocol-level fix (EIP-7932/8141 or a key-deactivation EIP). The demo shows the opt-in path and its cost, not full quantum safety, and the README says this in the first paragraph. The same goes for ERC-4337: the bundler's outer tx is still ECDSA.

## 7. Run phases (gated)

0. *(now)* Design and scaffold. No builds.
1. Toolchain: `foundryup` prebuilt only, pinned versions; compile **one** scheme at a time and run the correctness gate (the machine had 7 GB RAM).
2. Full gas table (local, no network).
3. Sepolia demo: built as a free, read-only `eth_call` path (no faucet, wallet or RPC key). Deploying our own contracts on Sepolia: not done in v1.

## 8. Credit

The verifiers are by ZKNox (MIT). The hybrid 4337 PQ account design is EF Kohaku `packages/pq-account`, which is cited only. Its repo shows no licence file on the GitHub API, so none of its code is copied. Hackathon 7702 prior art: ZKNoxHQ/PQKINGS. This project measures and packages; it adds no new cryptography.

## 9. Changes from the design (phase 1, 2026-12-13)

1. **Interface = ERC-7913.** `verify(bytes key, bytes32 hash, bytes sig) returns (bytes4)` returns the magic value `verify.selector`. ZKNox verifiers implement exactly this, so they are called directly with **no adapter hop**. The ECDSA baseline is wrapped once with the same shape, so every row pays the same call overhead.
2. **Compiler settings are ours, not upstream's.** Every row uses solc 0.8.30 / 200 runs / prague. Upstream ETHFALCON uses 0.8.25 / 10,000 runs / cancun, so our numbers differ from their README by design.
3. **Cold and warm.** In forge 1.10.1 every top-level call from a test starts with an empty EIP-2929 access set, and `vm.cool` has no further effect. The harness therefore measures cold and warm inside one call. `bench/test/AccessProbe.t.sol` pins this, so a forge upgrade that changes it fails loudly.
4. **KAT (G5)** is upstream's own KAT test, run unmodified in its submodule by `bench/kat.sh` with our compiler pins. It writes `report/raw/<scheme>-kat.json`, and G5 fails if that file is missing, not a pass, or for another upstream commit.
5. **PQ signing** goes through `bench/vectors/falcon_signer.py`, a wrapper around the pinned upstream Python reference with no crypto of its own. It runs as `.venv/bin/python -I`, with a venv in the project dir (pycryptodome 3.23.0, numpy 2.3.5, polyntt @ ZKNoxHQ/NTT `3ac5f5d`). Keys come from public seeds (test keys) and signing is deterministic. `ffi = true` only in `[profile.bench]`.
6. **Key setup is reported separately.** ETHFALCON keys live in an SSTORE2 pointer (`setKey`, ~295k gas once). The account stores 20 bytes, and each verify reads the 1,089-byte pointer code, which is included in the verify gas.

Run everything: `for s in ethfalcon falcon-512 mldsa-44 ethdilithium; do bench/kat.sh $s; done && FOUNDRY_PROFILE=bench forge test -j 1 --no-match-path 'bench/test/mutants/*'`
7. **`[profile.bench] gas_limit = 2^56-1`.** This is the test-transaction limit only, because G2 runs 160 ML-DSA verifications (about 1.3B gas) in one test. It changes no measured number. Note that under Osaka (EIP-7825) a real transaction is capped at 16,777,216 gas. Every `validateUserOp` measured here is below that, the largest being ML-DSA-44 at 8.5M.
8. **ML-DSA signer**: `bench/vectors/mldsa_signer.py` wraps the pinned `dilithium_py`. It needs `eth-abi==5.2.0` for the expanded-key encoding, which repeats upstream's `prepare_pk_for_deployment.py` because that file runs argv code at import.
9. **KAT strength differs by scheme and is stated in each `-kat.json` "what" field.** Falcon has 100 vectors per variant. ML-DSA-44 has 1 upstream vector plus 24 noble cross-implementation vectors (valid and must-reject). ETHDilithium has 1 upstream-generated vector only.
