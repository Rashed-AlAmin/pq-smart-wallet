# Blind security review, round 2: `contracts/PQDelegate7702.sol`

**Verdict:** no critical or high bug in the code as written. One Medium: the new codehash pin does not do what its NatSpec says. A proxied or storage-driven verifier keeps the same EXTCODEHASH while its behaviour changes, so in PQ_ONLY whoever controls the verifier's state controls the account. There are also 3 Low and 6 Info items.

**Scope.** I read `contracts/PQDelegate7702.sol`, its import `bench/src/IPQVerifier.sol`, and, only as needed, `lib/account-abstraction` (EntryPoint **v0.7.0**), `lib/openzeppelin-contracts` (**5.0.2**: ECDSA, SignatureChecker) and the key-loading code of the ZKNox verifiers in `lib/ETHFALCON` and `lib/ETHDILITHIUM`. I did not read test/, bench/ notes, README, METHOD, GATE or round 1. I ran no builds or tests.

**Evidence labels.** *Measured* = I checked it in the repo or recomputed it with `cast`. *Inferred* = it comes from my reading of the code or from EIP/ERC text recalled from memory, not run.

---

## Findings

### M-1 (Medium): the codehash pin does not pin behaviour (proxies, storage-driven verifiers)
**Location:** `_bindKey` L114-122, `_validate` L146, and the NatSpec at L27-28 ("a proxied or changed verifier makes validation FAIL, not pass").

**Issue.** EXTCODEHASH covers only the verifier's top-level runtime bytecode. The following verifiers keep a byte-identical codehash while their behaviour changes:
- **ERC-1967, UUPS, transparent or beacon proxies.** An upgrade writes a storage slot (or the beacon's storage), not the proxy's code. *Inferred.*
- **Verifiers that read their own storage** (an owner-settable flag, a key table, a "trusted forwarder") or that CALL or DELEGATECALL an address read from storage. *Inferred.*
- **A same-runtime-code redeploy** (CREATE2 at the same address after a same-tx SELFDESTRUCT under EIP-6780) whose constructor writes different storage. The runtime code is the same, so the hash is the same. *Inferred.* This is only reachable inside a rotation bundle.

**Exploit.** The user binds a verifier that sits behind an upgradeable proxy, for example a "canonical" ERC-7913 deployment the user trusts. The account then enters PQ_ONLY. The proxy admin, or anyone who compromises the admin key, upgrades the implementation to `return 0x024ad318` (the verify magic) for every input.
1. The attacker calls `EntryPoint.handleOps([op])` directly. handleOps is permissionless (v0.7 `handleOps` is only `nonReentrant`; *measured*).
2. The op has `sender = victim` and `signature = abi.encode("", anything)`.
3. L146 passes because the codehash is unchanged. `_pqValidMem` returns true.
4. `execute(attacker, balance, "")` runs. The account is fully taken over with no ECDSA key needed.

In HYBRID the attacker also needs the ECDSA key, but a quantum attacker is exactly the party who has it. ERC-7562 offers no protection: such a verifier reads non-associated storage (the STO rules forbid that for an unstaked account), so the public mempool rejects it, but the attacker never uses the mempool.

**Fix.**
1. Correct the NatSpec: the pin detects *code* replacement only, never proxy upgrades or state changes.
2. Bind only verifiers that are pinnable by construction. Preferred: pin by codehash against an allow-list of audited, immutable, storage-free verifier codehashes, which keeps user choice among vetted builds. Alternative: deploy the verifier from a factory whose bytecode carries no SLOAD/DELEGATECALL/CALLCODE.
3. At minimum, have the wallet UI refuse targets with a non-zero EIP-1967 implementation or beacon slot.

The shipped ZKNox Falcon and Dilithium verifiers are stateless: they use EXTCODECOPY and SSTORE2.read on the key pointer and no SLOAD (*measured* by grep). They are not affected today.

### L-1 (Low): an EIP-7702-delegated EOA is accepted as a verifier, giving its owner a kill switch, and possibly a behaviour switch
**Location:** `_bindKey` L115-116.

**Issue.** A delegated EOA has non-empty code, the 23-byte designator `0xef0100‖target`. It passes `code.length != 0`, and the pin becomes `keccak256(designator)`. That pins the *target address*, not the EOA's storage (*inferred*: EIP-7702 as shipped makes EXTCODESIZE/EXTCODEHASH see the designator).

**Exploit, two variants.**
- **(a) Brick.** The verifier-EOA's owner, or a quantum attacker who recovers that EOA's secp256k1 key, re-delegates it. The codehash changes and every UserOp of the victim fails. The fix path (`rotateKey`) is itself a UserOp and needs a passing validation, so it is unreachable. A PQ_ONLY account then has no working PQ path. Only the accepted ECDSA escape remains (plain txs or re-delegation).
- **(b) Silent change.** If the target reads storage, the owner can re-delegate to a storage writer, rewrite storage, and re-delegate back. The hash is identical again and the behaviour has changed (same class as M-1).

**ERC-7562.** As I recall the AUTH rules, an address with a 7702 delegation may be accessed during validation only if it is the sender. If so, these ops are not bundleable in the canonical mempool. *Inferred; I did not check the spec text.*

**Fix.** In `_bindKey`, reject `code.length == 23 && bytes3(code) == 0xef0100`.

### L-2 (Low): no in-contract recovery from codehash drift
**Location:** `rotateKey` L107-112 together with `_validate` L146.

**Issue.** Any mismatch between the stored hash and the verifier's current hash makes validation fail closed. Rotation needs a validated UserOp, so a mismatch can never be repaired through the contract. Ways to reach a mismatch:
- L-1(a);
- a verifier created and SELFDESTRUCTed in the same tx as a rotation bundle, after which its codehash becomes 0;
- see also L-3.

Failing closed is the right default. The consequence is that the only way out is the ECDSA key, the very factor PQ_ONLY is meant to retire.

**Fix.** Accept the behaviour and document it. Optionally add a pre-bound backup verifier and key (a second immutable verifier) that can authorise `rotateKey` alone.

### L-3 (Low): accounts bound under the previous layout are bricked on upgrade
**Location:** `Layout` L38-43, and the namespace id `pqwallet.delegate.v1`, which is unchanged.

**Issue.** Appending `verifierCodeHash` at slot+2 is layout-safe: `mode` (uint8) and `verifier` (address) share the base slot, `pqKey` sits at +1 and the hash at +2. I recomputed the ERC-7201 slot: `cast index-erc7201 "pqwallet.delegate.v1"` = `0x13d7…a400`, which matches (*measured*).

However, an EOA that bound a key under the pre-pinning delegate and then re-delegates to this build has `verifierCodeHash == 0`. That differs from the codehash of any verifier with code, so every UserOp fails. Because of L-2 it cannot repair itself. It must re-delegate back to the old implementation using ECDSA.

**Fix.** Use a new namespace (`…v2`, so legacy users start UNSET and re-bind with their own tx). Alternatively, add a one-off `migratePin()` that needs `msg.sender == address(this)`, `mode != UNSET` and `verifierCodeHash == 0`, plus a PQ proof by the current key.

Relevant only if any round-1 deployment was actually used.

### I-1 (Info): bind and rotation proofs are reusable forever, with no epoch and no bind/rotate separation
**Location:** `bindDigest` L90-92.

**Issue.** The digest is `(tag, chainid, account, verifier, keccak(key))`: no rotation counter and no distinction between a bind and a rotate. Every past proof is public in calldata. Whoever holds the *current* factors can therefore rotate back to any previously bound (V, K), for example a key that was rotated away from because it leaked, without that key's fresh consent. Rotating back also revives any unsubmitted UserOps signed under K whose nonces are still unused.

Rotating to the *same* (V, K) is allowed and harmless. It only rewrites the same codehash, because validation just passed with that hash.

**Impact.** Low. It already requires the current factors.

**Fix.** Add a `uint64 epoch` to `Layout`, appended. Include the epoch (or `keccak(l.pqKey)`) and an op tag (bind vs rotate) in the digest, and increment the epoch on every `_bindKey`.

### I-2 (Info): rotation does not revoke ops already validated in the same bundle
**Issue.** v0.7 validates all ops and then executes them (`handleOps`, *measured*). An op signed by the old key that is placed after the rotation op in the same bundle executes after the rotation.

**Impact.** This gives nothing beyond what an attacker holding the old key already has, because they could simply front-run. Document it for emergency rotation.

### I-3 (Info): the key binding covers the key *reference*, not the key material
**Issue.** For ZKNox verifiers the ERC-7913 key is a 20-byte SSTORE2 pointer (*measured*: `falcon_loadKeyPointer`, `ZKNOX_dilithium.verify`). So `keccak(key)` and the pin cover neither the pointer's code nor the key itself.

**Why it is safe today.** Pointers start with STOP, so they cannot SELFDESTRUCT and are immutable after the tx that creates them. The Falcon loader also checks the exact size and the STOP byte.

**Caveats.**
- The Dilithium loader takes the first 20 bytes of `pk` regardless of its length. Different `key` bytes can therefore name the same key, so "same key" cannot be detected by comparing bytes.
- Third-party verifiers that dereference keys need the same immutability property.

### I-4 (Info): ECDSA is checked over the raw `userOpHash` (no EIP-191 prefix)
**Location:** L150.

**Issue.** The user's wallet must sign a raw digest (eth_sign style), which is a phishing surface. It yields only one of the two HYBRID factors, so it is not exploitable alone.

**Fix.** Use `toEthSignedMessageHash` if wallet UX allows.

### I-5 (Info): no ERC-1271, which is good for PQ but must stay that way
**Issue.** Permit2-style checkers that branch on `code.length` will now call `isValidSignature`, which reverts, so ECDSA approvals fail there. That is good for PQ. OZ `SignatureChecker.isValidSignatureNow`, however, tries `ECDSA.tryRecover` *first* (*measured*, OZ 5.0.2 L22-27). ECDSA-signed approvals therefore still pass through it. This is an extension of the accepted EIP-2612 limit.

**Fix.** If ERC-1271 is ever added, it must not accept ECDSA alone in PQ_ONLY.

### I-6 (Info): generic side effects of having code
**Issue.** ERC-777 `send` to the account now reverts, because there is no ERC-1820 registration. `isContract`-style checks also flip.

**Impact.** Functional only, not a security issue.

---

## Areas checked, nothing found

- **Auth gates** (*measured*):
  - `setPQKey` is self-only and runs only in UNSET.
  - `rotateKey`, `execute` and `enablePQOnly` are EntryPoint-only.
  - `execute(address(this), …)` arrives with `msg.sender == this`, so the EntryPoint-only functions reject it. `setPQKey` is unreachable that way, because `mode != UNSET` whenever `execute` can run.
  - In PQ_ONLY no function accepts ECDSA alone.
- **Initialisation front-run** (*inferred*): none. Binding needs the EOA's own tx, and a type-4 tx to self can delegate and bind atomically.
- **EntryPoint trust** (*measured*, v0.7):
  - EP calls the sender only with the sender's own validated `callData`, or with `executeUserOp` (not implemented here, so it reverts).
  - `delegateAndRevert` always reverts, so any EP-context call into the account is rolled back.
  - Beneficiary, `withdrawTo` and stake payouts use empty calldata and land in `receive()`.
  - The aggregated-ops path rejects our 0/1 return.
  - `handleOps` is `nonReentrant`.
- **Replay** (*inferred*):
  - UserOps: `userOpHash` binds the EP address, chainid, sender and nonce.
  - Bind digests: bound to chainid, account, verifier and key.
  - Cross-domain collisions between `bindDigest` and `userOpHash`: infeasible.
  - Signature malleability (non-strict `abi.decode`, PQ salts): irrelevant, because the signature is outside the hash.
- **Codehash edge cases** (*inferred*):
  - A non-existent address has hash 0 and an empty-code address has `keccak("")`. Neither can equal a stored pin, because bind requires `code.length > 0`.
  - Precompiles and in-constructor contracts are rejected (`NoVerifierCode`).
  - `verifier == address(this)`: the designator has code, but there is no `verify` and no fallback, so the call reverts and `BadProof` follows.
  - Redeploying different code at the same address changes the hash, so validation fails.
- **Return values** (*measured*):
  - `PQVerifierResult.isValid` requires success, exactly 32 bytes and the magic value.
  - ECDSA `tryRecover` errors are checked (OZ 5.0.2: 65-byte signatures only, low-s).
  - `execute` bubbles reverts.
  - The ignored prefund `ok` is fine, because the EntryPoint checks the deposit itself.
  - Malformed signatures return `SIG_VALIDATION_FAILED` via the self-staticcall decoder.
- **Reentrancy** (*inferred*): `_bindKey` and validation use only STATICCALL. Re-entry from an `execute` target cannot pass any gate.
- **Lifecycle** (*measured*):
  - UNSET → HYBRID happens only via `setPQKey`.
  - HYBRID → PQ_ONLY happens only via `enablePQOnly` (EP-only, requires HYBRID).
  - `rotateKey` keeps the mode and reverts in UNSET.
  - There is no path back except the accepted re-delegation limit.
- **Storage** (*measured*):
  - The ERC-7201 slot is correct and the appended field is safe (see L-3 for migration).
  - Overwriting a shorter `pqKey` clears the old tail slots (Solidity semantics).
- **Receiver hooks and ERC-165** (*measured* with `cast sig`):
  - 0x150b7a02, 0xf23a6e61 and 0xbc197c81 are correct.
  - 0x4e2312e0 = 0xf23a6e61 ^ 0xbc197c81 is correct, as is 0x01ffc9a7.
  - `supportsInterface(0xffffffff)` returns false.
  - The hooks are `pure`. Accepting every token matches pre-delegation EOA semantics, so there is no new risk.
- **ERC-7562, account side** (*inferred*):
  - Reads only its own storage.
  - EXTCODEHASH on a verifier that has code is allowed.
  - The GAS opcode is used only immediately before CALL or STATICCALL.
  - The self-staticcall targets the sender itself.
  - The value transfer to the EntryPoint uses empty calldata.
  - No banned opcodes in the account's own code.
  - Verifier compliance depends on the verifier: the ZKNox ones are code-only, while proxied or 7702 verifiers are not (M-1, L-1).

**Open ask:** decide on M-1. Either restrict verifiers to vetted, immutable, storage-free codehashes, or narrow the NatSpec claim. Adding the `0xef0100` reject from L-1 costs about one line.
