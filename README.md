# pq-smart-wallet

> **Research demo. Not audited. Testnet only. Do not use with real funds.**

What a quantum-safe Ethereum account costs **today**, measured fairly, plus a minimal opt-in path for an existing address.

- **PQ-Bench**: one harness, one method, every on-chain post-quantum verifier we could pin (Falcon, ML-DSA, hash-based), compared side by side with ECDSA. The method is in [METHOD.md](METHOD.md).
- **7702 killswitch**: an EIP-7702 delegate that lets an existing EOA add a post-quantum key and later turn ECDSA off for calls through the delegate. See METHOD.md §6 for its honest limits.
- **Demo page**: sign with a PQ key, verify on Sepolia, and see the gas next to ECDSA. *(planned)*

## Why
The author's paper measured how ready Ethereum clients are for the post-quantum migration *(link when public)*. This repo measures the on-chain side of the same problem and ships a small, honest fix.

## Status
Design phase. See [SURVEY.md](SURVEY.md) for prior art and [METHOD.md](METHOD.md) for the benchmark design. No results yet.

## Credit
The post-quantum verifiers are by [ZKNox](https://github.com/ZKNoxHQ) (ETHFALCON, ETHDILITHIUM, ethshrincs; MIT). The account design is inspired by the Ethereum Foundation's [Kohaku pq-account](https://github.com/ethereum/kohaku/tree/master/packages/pq-account). This project adds no new cryptography; it measures and packages existing work.

## Licence
MIT (see [LICENSE](LICENSE)). Third-party code keeps its own licence.
