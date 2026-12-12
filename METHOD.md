# METHOD: how PQ-Bench measures

Status: design only. Nothing here has been run yet. Every number this project publishes must come from a run of this harness at a pinned commit. Numbers quoted from other projects stay in SURVEY.md and are labelled "as reported".

## 1. Question

What does it cost **on Ethereum today, with no new precompiles**, for a smart account to authorise one transaction with each signature scheme? The answer should be measured the same way for every scheme, so the rows are comparable.

## 2. Schemes under test

| ID | Scheme | Source (pinned) | Licence |
|---|---|---|---|
| `ecdsa-k1` | secp256k1 ECDSA via `ecrecover` | EVM precompile 0x01 (baseline) | n/a |
| `p256` | secp256r1 via RIP-7212 / EIP-7951 precompile 0x100 | precompile (Sepolia support to verify before run) | n/a |
| `falcon-512` | Falcon-512, NIST (SHAKE256) | ZKNoxHQ/ETHFALCON | MIT |
| `ethfalcon` | Falcon-512, Keccak-based (EVM-friendly) | ZKNoxHQ/ETHFALCON | MIT |
| `mldsa-44` | ML-DSA-44 (FIPS 204) | ZKNoxHQ/ETHDILITHIUM | MIT |
| `ethdilithium` | ML-DSA, Keccak-based variant | ZKNoxHQ/ETHDILITHIUM | MIT |
| `shrincs` | hash-based (SPHINCS-family) | ZKNoxHQ/ethshrincs | MIT (repo metadata, re-check LICENSE file at pin) |

**WOTS+: future work.** On 2026-12-13 no permissively licensed Solidity WOTS+ verifier was found. QVault and quip `hashsigs-solidity` are both AGPL-3.0. We do not write our own (decision by the manager). `shrincs` is the hash-based row instead.

Pinned commits, as seen 2026-12-13 by `git ls-remote` (the lockfile `bench/pins.toml` is the source of truth once it exists):

| Repo | Ref | Commit |
|---|---|---|
| ZKNoxHQ/ETHFALCON | HEAD (main) | `16df086603d3eba46ca2136a52cafec2b4f99c09` |
| ZKNoxHQ/ETHFALCON | exp/pq-verifier-gas | `e531f679ac7da5c91001e76048b56896925d3cbf` |
| ZKNoxHQ/ETHDILITHIUM | HEAD (main) | `06f38c10ba9df2146a9196a1bb7195de3990a2f3` |
| ZKNoxHQ/ETHDILITHIUM | perf/dot-kernels | `ec2f7e61c1f130da920994ff344a7d5c14a79469` |
| ZKNoxHQ/ethshrincs | HEAD | `f54588265114e5918b48938ddc286a9395ed5284` |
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
1. When the manager clears RAM: `foundryup` prebuilt only, pin the versions, compile **one** scheme at a time, run the correctness gate.
2. Full gas table (local, no network).
3. Sepolia demo, which needs a faucet wallet and an RPC key. **Ask the manager first.**

## 8. Credit

The verifiers are by ZKNox (MIT). The hybrid 4337 PQ account design is EF Kohaku `packages/pq-account`, which is cited only. Its repo shows no licence file on the GitHub API, so none of its code is copied. Hackathon 7702 prior art: ZKNoxHQ/PQKINGS. This project measures and packages; it adds no new cryptography.
