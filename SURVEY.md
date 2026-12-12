# SURVEY: on-chain post-quantum verifiers and wallets (Step 0)

Date: 2026-12-13. Read from public sources only; nothing was built or run.
**Every gas number below is as reported by its source. We have measured none of them.** The sources use different solc versions, branches, input encodings, and execution-only vs total-tx accounting, so the numbers are **not comparable to each other**.

## 1. Verifiers (signature check only, no account)

| Project | Scheme | Licence | Reported gas | Maturity |
|---|---|---|---|---|
| [ZKNoxHQ/ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON) | Falcon-512 (NIST), ETHFALCON (Keccak variant), EPERVIER (recover) | MIT | main: NIST 3.8M, ETHFALCON 1.4M, EPERVIER 1.6M. Exp. branch `exp/pq-verifier-gas`: Falcon-512 447k exec / ~500k total tx; Falcon-1024 846k exec | "experimental, not audited, DO NOT USE IN PRODUCTION"; internal audit fixes 2026-11-16; active (updated 10 Dec 2026) |
| [ZKNoxHQ/ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM) | ML-DSA (FIPS 204), ETHDilithium | MIT | main: ML-DSA 8.1M, ETHDilithium 4.9M. Branch `perf/dot-kernels`: ML-DSA-44 933k exec (+309k calldata), ETHDilithium 569k, ML-DSA-65 1.11M, ML-DSA-87 1.52M | same "not audited" warning; active (8 Dec 2026) |
| [ZKNoxHQ/ethshrincs](https://github.com/ZKNoxHQ) | SPHINCS-style hash-based for AA | MIT (org listing) | not checked | not read; updated 12 Dec 2026 |
| [EIP-7885](https://eips.ethereum.org/EIPS/eip-7885) NTT precompile | building block for Falcon/Dilithium | CC0 | ETHFALCON ~1.8M → ~479k with precompile | Draft; not on mainnet |

Both ZKNox verifiers expose the ERC-7913 interface `verify(bytes pubkey, bytes32 digest, bytes sig)`, so they plug into any account.

## 2. Accounts (wallets that use a PQ signature)

| Project | Type | Scheme | Licence | Reported gas | Maturity |
|---|---|---|---|---|---|
| [ethereum/kohaku `packages/pq-account`](https://github.com/ethereum/kohaku/tree/master/packages/pq-account) (EF) | ERC-4337, **hybrid** (ECDSA k1/r1 AND PQ, both required) | ZKNox Falcon, ETHFALCON, ML-DSA, ML-DSA-ETH | **none detected (GitHub API licence = null) — cite only, never copy** | Sepolia UserOp: ETHFALCON 1.69M, FALCON 4.06M, MLDSA-ETH 5.12M, MLDSA 8.39M (README says examples are older than current code) | "UNAUDITED, NOT READY FOR PRODUCTION"; press ran it as "PQ account for $0.07" (Jun 2026) |
| [ZKNoxHQ/PQKINGS](https://github.com/ZKNoxHQ/PQKINGS) | **EIP-7702** hybrid (ECDSA + Falcon-512) | Falcon via ETHFALCON fork | not visible | none published | ETHPrague hackathon project |
| ZKNoxHQ/ZKipper | 7702 hybrid with role-based access | not read | not read | not read | named on org profile only |
| [regitxx/qvault](https://github.com/regitxx/qvault) | ERC-4337 v0.7 vault, Safe guard | WOTS+ / XMSS (hash-based, one-time keys) | **AGPL-3.0** + commercial | verify 30.6k (WOTS+C) / 47.8k (WOTS+ +XMSS); validateUserOp 120.5k | 1 star, self-reported, no third-party audit |
| [qvltmy/quantum-vault](https://github.com/qvltmy/quantum-vault) | ERC-4337 vault | WOTS+ | not checked | not checked | multi-chain claims, unchecked |
| [Anchor Vault](https://anchorwallet.ca/) (Pauli Group "LAMB") | 4337 + Lamport-gated contracts | Lamport | closed product | Lamport signatures 10–50 KB, so cold storage only | commercial |

## 3. Protocol track (not something we build, but it frames the story)

- **[EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) Frame Transaction.** Native AA with arbitrary EVM validation, giving an "off-ramp" from ECDSA. Draft, and the ACDE placeholder for native AA. It removes the ERC-4337 weakness that **the bundler's outer tx is still ECDSA**.
- **[EIP-7932](https://ethereum-magicians.org/t/eip-7932-multi-algorithm-signing-support-algorithmic-transactions/23514).** A registry of alternative tx signature algorithms. EIP-8030 adds P256 to it, EIP-7980 adds Ed25519, and **EIP-8052** adds Falcon-512 (0xFA / 0xFB). EIP-8051 is an ML-DSA precompile. All are drafts.
- **[pq.ethereum.org](https://pq.ethereum.org)** (updated 11 Dec 2026). EF PQ team formed Jan 2026. Says "post-quantum accounts are being tested now", first PQ devnets are live, and it targets H1 2027.

## 4. What this means for us

- A "clean 4337 account that plugs in ZKNox verifiers" **already exists**: EF Kohaku `pq-account`, the same verifiers, hybrid, on Sepolia. Rebuilding it would be a copy.
- Hash-based 4337 vaults also exist (QVault), but they are AGPL, so **we do not reuse their code**.
- The real gap is **a fair comparison**. Published numbers for the same scheme range from 447k to 3.8M (Falcon) and 933k to 8.39M (ML-DSA), depending on branch, encoding and accounting. No one has run all schemes in one harness with one method that counts both execution and calldata.
- 7702 (upgrade an existing EOA, keeping its address and funds) has only a hackathon implementation (PQKINGS).

## 5. Proposed angle (ONE)

**"PQ-Bench + 7702 killswitch": a reproducible, single-harness gas benchmark of every on-chain PQ option, plus a minimal EIP-7702 hybrid delegate built on the winner.**
1. A Foundry harness (prebuilt binaries) that pins the solc version and commit, and measures for ECDSA, P256, Falcon-512, ETHFALCON, ML-DSA-44, ETHDilithium and WOTS+ (own clean-room or MIT code only). Metrics: execution gas, calldata gas, full `validateUserOp` gas, signature and key bytes. Output is one table plus a CSV that CI regenerates.
2. A minimal EIP-7702 delegate: a user's existing EOA keeps its address and adds a PQ key. ECDSA keeps working until the user flips a "killswitch", after which only PQ signatures are accepted. It reuses MIT ZKNox verifiers with credit.
3. A demo page (testnet only). README story: "the paper measured client-side migration readiness, and this measures the on-chain cost and ships the opt-in path."

Why this one: it is the only piece nobody has shipped (a neutral benchmark), and it matches the paper's "measure first" method. It is small enough to finish under the RAM limit, and it does not compete with EF Kohaku. It cites Kohaku.

Open questions at survey time, since resolved: the Kohaku licence (we only cite it and never copy from it), and whether WOTS+ is in scope (it is future work: no permissively licensed Solidity verifier exists, see METHOD.md).

## 6. Follow-up checks (2026-12-13)
- Kohaku: GitHub API reports no licence, so we treat it as all rights reserved. Cite only.
- ZKNoxHQ/ethshrincs: MIT per GitHub API ("SCHRINCS in solidity for EVM AA deployment"). It becomes the hash-based row.
- WOTS+: no permissive Solidity verifier found. quip.network `hashsigs-solidity` and QVault are both AGPL-3.0, so WOTS+ is **future work**.
