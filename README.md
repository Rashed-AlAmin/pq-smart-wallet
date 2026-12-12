# pq-smart-wallet

> ⚠️ **Research demo. Not audited. Testnet only. Do not use with real funds.**
> This project adds **no new cryptography**. It measures and packages existing, unaudited post-quantum verifiers (credits below).

<!-- DRAFT: every ⟨TBD⟩ is filled ONLY from bench/report output at a pinned commit. Never fill one by hand. -->

**What does it cost, today, on Ethereum, to authorise a transaction with a post-quantum signature instead of ECDSA, and how can an existing address opt in?**

This repo answers that in three parts:

1. **PQ-Bench.** One harness with one method measures every on-chain post-quantum verifier we could pin, side by side with ECDSA. → [METHOD.md](METHOD.md)
2. **PQDelegate7702 ("killswitch").** An EIP-7702 delegate that lets an existing EOA add a post-quantum key, require it alongside ECDSA, and later turn ECDSA off for calls through the delegate. Read the limits below before trusting it.
3. **Demo page.** Sign with a post-quantum key in your browser, verify it on Sepolia for free, flip one bit and watch it fail, and compare the gas with ECDSA. → [demo/DESIGN.md](demo/DESIGN.md)

## Why this exists

My research paper ⟨TBD: title + link when public⟩ measures how signature schemes are wired into blockchain clients and finds their abstractions are shaped like the old scheme. That is the *off-chain* side of the migration problem. This repo looks at the *on-chain* side: published gas figures for the same post-quantum scheme differ by up to ~9× between sources (ML-DSA: 0.93M to 8.39M gas, as reported) (see [SURVEY.md](SURVEY.md)), because they use different branches, encodings and gas accounting. You can't plan a migration on numbers that don't agree. So: **measure fairly first, then ship the smallest honest fix.**

## Results

Measured by PQ-Bench at commit ⟨TBD⟩, solc ⟨TBD⟩, EVM `prague`. Cold access, median of ≥10 signatures (min–max in [RESULTS.md](RESULTS.md)). A row appears only if the scheme passes the [correctness gate](bench/GATE.md).

| Scheme | Gate | Verify (exec gas) | Calldata gas | `validateUserOp` | Sig bytes | Pubkey bytes |
|---|---|---|---|---|---|---|
| ECDSA secp256k1 (baseline) | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | 65 | 64 |
| P-256 (precompile) | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | 64 | 64 |
| Falcon-512 (NIST) | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ |
| ETHFALCON | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ |
| ML-DSA-44 (FIPS 204) | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ |
| ETHDilithium | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ |
| SHRINCS (hash-based) | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ | ⟨TBD⟩ |

The headline table uses upstream **main** branches. Faster experimental branches are measured separately in RESULTS.md and are not mixed in. One-off key setup cost is reported separately, never folded into per-transaction gas.

## Honest limits (read before using)

- **Unaudited.** The verifiers are experimental, and upstream says "DO NOT USE IN PRODUCTION". Our account and delegate contracts are unaudited too.
- **7702 does not make an EOA quantum-safe.** Even after the killswitch, the EOA's original secp256k1 key can still (a) send a plain transaction, (b) sign a new EIP-7702 delegation that replaces this contract, and (c) sign **off-chain approvals** that other contracts check with plain `ecrecover`. EIP-2612 `permit` is the main case: an attacker holding the old key can sign a permit, submit it from their own address and drain those tokens, with no transaction from your account. A quantum attacker who recovers that key wins. The test suite *asserts* these bypasses still work (gate cases **D7** and **D10**), so this paragraph can't silently go stale. Closing the gap needs a protocol change (e.g. [EIP-7932](https://ethereum-magicians.org/t/eip-7932-multi-algorithm-signing-support-algorithmic-transactions/23514), [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141), or a key-deactivation EIP).
- **ERC-4337 is not end-to-end post-quantum.** The bundler's outer transaction is still signed with ECDSA. The account is protected; the transport is not.
- **Only vetted verifiers can be used.** Each deployment of the delegate carries an immutable allow-list of verifier code hashes: builds whose bytecode has no storage access and no external calls (checked by `bench/verifier_purity.py`). The hash is re-checked on every UserOp, so a code change makes validation fail. `rotateKey` moves to another listed verifier/key and needs your current factors plus a fresh proof by the new key. Old proofs can't be replayed. The contract does not check that the allow-list itself is right: that is the deployer's vetting.
- **No in-contract recovery.** If the PQ key is lost, the only way out is the old EOA key re-delegating, which is the same EIP-7702 limit as above.
- **Bundler compatibility is only partly checked.** Storage and code-access rules are measured, and banned opcodes are scanned statically, but a full ERC-7562 tracer run is still to do (see [bench/ERC7562.md](bench/ERC7562.md)).
- **Demo variants.** The browser signs live with **NIST ML-DSA-44** only. ETHFALCON/ETHDilithium appear as **pre-signed test vectors** (made offline with the upstream signer), clearly labelled, because no browser signer exists for those Keccak-based variants.
- **Demo verifiers are not ours.** Until we deploy our own, the demo calls verifier contracts deployed on Sepolia by ZKNox / EF Kohaku. The page names each address and its source.
- **Local gas ≠ every chain.** Numbers are measured under `prague` rules on a local EVM. L2s and future forks (e.g. an NTT precompile, [EIP-7885](https://eips.ethereum.org/EIPS/eip-7885)) will change them.

## Reproduce

Tested from a fresh clone on 2026-12-13 (Linux, 7 GB RAM; peak about 200 MB per run).

```bash
git clone --recursive <this repo> && cd pq-smart-wallet   # or: git submodule update --init --recursive
foundryup --install stable                    # prebuilt Foundry; results were produced with forge 1.10.1 (7c15a1dd)
python3 -m venv .venv && .venv/bin/pip install -r bench/requirements.txt   # pinned deps of the PQ test-vector signers

# 1. upstream KATs, run unmodified inside each submodule under our compiler pins (G5 reads these results)
for s in ethfalcon falcon-512 mldsa-44 ethdilithium; do bench/kat.sh $s; done

# 2. correctness gate + gas for every scheme and the 7702 delegate (writes bench/report/raw/*.json)
FOUNDRY_PROFILE=bench forge test -j 1 --no-match-path 'bench/test/mutants/*'

# 3. mutation ledgers: every mutant must FAIL the gate
FOUNDRY_PROFILE=bench forge test -j 1 --match-path 'bench/test/mutants/*' --no-match-test gas_report
python3 bench/mutate_delegate.py
```

- `FOUNDRY_PROFILE=bench` is the only profile with `ffi = true`: PQ signatures come from the pinned upstream Python reference through `vm.ffi`, run as `.venv/bin/python -I`.
- The first run generates 40 test keys (about 13 s each for Falcon) and caches them in `bench/vectors/.cache/`.
- `-j 1` keeps memory flat. The ML-DSA tests are the slowest (a few minutes).
- Expected: every suite passes except the ML-DSA rows' G7 case (see [bench/RESULTS.md](bench/RESULTS.md)). The ECDSA row's G5 is skipped (no upstream KAT applies).
- Demo: `python3 -m http.server 8765 --directory demo`, then open http://127.0.0.1:8765. Its assets are rebuilt by `demo/build_assets.py` (see [demo/DESIGN.md](demo/DESIGN.md)).

## Credits

- **[ZKNox](https://github.com/ZKNoxHQ)**: [ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON), [ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM), [ethshrincs](https://github.com/ZKNoxHQ/ethshrincs) (MIT). All the post-quantum verification code measured here is theirs.
- **Ethereum Foundation, [Kohaku `pq-account`](https://github.com/ethereum/kohaku/tree/master/packages/pq-account)**: the hybrid ERC-4337 post-quantum account design that inspired ours. It is cited only, and no code is copied (no licence detected).
- **[ZKNoxHQ/PQKINGS](https://github.com/ZKNoxHQ/PQKINGS)**: prior hackathon work on a 7702 hybrid account.
- **[noble-post-quantum](https://github.com/paulmillr/noble-post-quantum)** (MIT): the in-browser ML-DSA signer for the demo.

This project measures and packages their work. Any mistakes in measurement are ours.

## Licence

MIT, see [LICENSE](LICENSE). Third-party code keeps its own licence.
