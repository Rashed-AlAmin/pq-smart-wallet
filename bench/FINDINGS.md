# Findings from PQ-Bench runs

Findings about upstream code. Status: F-1 **fixed upstream**: reported on 2026-12-13 as [ZKNoxHQ/ETHDILITHIUM#46](https://github.com/ZKNoxHQ/ETHDILITHIUM/pull/46) (fix + test) and merged on 2026-12-13 as `f04d3ed`. This repo now pins `f04d3ed`, and G7 passes for both ML-DSA verifiers. The text below describes the earlier pin `06f38c1`.

## F-1: ZKNox ML-DSA verifiers accept non-canonical key encodings (gate case G7)

- **Where:** `lib/ETHDILITHIUM` @ `06f38c10`, `ZKNOX_dilithium.verify(bytes,bytes32,bytes)` and `ZKNOX_ethdilithium.verify(bytes,bytes32,bytes)`.
- **What:** the key (a 20-byte SSTORE2 pointer) is read with `shr(96, calldataload(pk.offset))`, and `pk.length` is never checked. So `pk || anything` verifies exactly like `pk`. A 19-byte truncation also verifies whenever the pointer's last byte is `0x00`, because ABI zero-padding restores it.
- **Measured** (2026-12-13): for all 10 test keys of both schemes, `verify(pk || 0x00, d, sig)` returns the magic value (G7 fails on its first iteration). A 19-byte truncation was accepted for 1 of 3 keys probed: key 2, whose pointer is `…cd00`. Reproduce with `FOUNDRY_PROFILE=bench forge test --match-test G7 -j 1`.
- **Sibling done right:** ETHFALCON @ `16df086` rejects any `_pubkey.length != 20` in `falcon_loadKeyPointer`. That check came from upstream commit `488da0b` ("canonical Falcon public keys … L-2, L-3"), so ZKNox has treated this class as an audit finding for Falcon.
- **Why it can matter (inferred, not demonstrated):** ERC-7913 identifies a signer by its `(verifier, key bytes)`. Code that deduplicates signers by key bytes (e.g. an ERC-7913 multisig) would see `pk` and `pk||00` as two signers backed by one PQ key. Exploiting that needs whoever configures the signer set to register both encodings, so it is not a direct attacker path. **Severity: low / defence-in-depth.** It is not a signature forgery: the signature itself is still checked.
- **Effect on PQ-Bench numbers:** none. Gas is measured on canonical 20-byte keys only.
- **Gate history:** the original G7 (truncate the last byte) caught this only by chance, on the one key whose pointer ends in `00`. G7 now also appends `0x00` and `0xff`, which catches it deterministically for any key.

**F-1 and the delegate's allow-list (2026-12-13):** the ZKNox ML-DSA verifiers pass the purity check, so they *can* be allow-listed, but they still carry F-1. Inside PQDelegate7702 this is not exploitable by a third party: the account stores and proves the exact key bytes it bound. Until [#46](https://github.com/ZKNoxHQ/ETHDILITHIUM/pull/46) was merged, the ML-DSA verifiers were kept off every allow-list. Builds from `f04d3ed` on carry the fix. (Upstream notes the same check is still missing on the experimental `perf/dot-kernels` branch; do not allow-list builds from that branch.)
