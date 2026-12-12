<!-- DRAFT. NOT FILED. PAUSED: Rashed decides on 2026-12-14 whether and how to contact ZKNox. Do not file, post or send. -->

**Title:** ERC-7913 `verify` accepts non-canonical key lengths in ZKNOX_dilithium / ZKNOX_ethdilithium (parity with ETHFALCON L-2)

Hi, and thanks for ETHDILITHIUM. We've been benchmarking it and found one small inconsistency with ETHFALCON.

In `ZKNOX_dilithium.sol` and `ZKNOX_ethdilithium.sol` (checked at `06f38c1`, current `main`), `verify(bytes pk, bytes32 m, bytes sig)` reads the SSTORE2 pointer with `shr(96, calldataload(pk.offset))` but never checks `pk.length`. So `pk || anything` verifies exactly like `pk`. A 19-byte truncation also verifies when the pointer's last byte is `0x00`, because ABI zero-padding restores it. The context variant `verify(bytes,bytes,bytes,bytes)` has the same behaviour, via `mload(add(pk, 20))`.

This is not a forgery: the signature is still fully checked. It does mean one key has many byte encodings. That can matter for code that identifies an ERC-7913 signer by its key bytes, for example signer deduplication. ETHFALCON already rejects `_pubkey.length != 20` in `falcon_loadKeyPointer` since the 2026-11-16 audit fixes (L-2, #61), so this would just bring the ML-DSA verifiers in line.

Suggested fix (attached patch, +10 lines in src): `if (pk.length != 20) return 0xFFFFFFFF;` in the ERC-7913 path, matching its signature-length check, and `require(pk.length == 20, "invalid public key length")` in the context path. Also attached: `test/pk_length.t.sol` (noble vector for ML-DSA, `PythonSigner` for ETH mode). It fails on `main` and passes with the fix, and the full suite passes (49/49).

Happy to open this as a PR instead if you prefer.
