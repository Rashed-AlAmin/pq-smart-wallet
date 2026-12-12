# Blind review 3: final pre-public security review

Scope read: `contracts/PQDelegate7702.sol`, `contracts/PQAccount.sol`, `bench/src/IPQVerifier.sol` (imported by both),
and as needed from `lib/`: account-abstraction v0.7.0 (`BaseAccount`, `Helpers`, `EntryPoint.delegateAndRevert`),
OpenZeppelin v5.0.2 `ECDSA.tryRecover`, ETHFALCON `falcon_loadKeyPointer`; plus `README.md`, `LICENSING.md`, `LICENSE`.
Not read: earlier blind reviews, tests, METHOD, GATE, FINDINGS, author notes. No build or test was run.
Reviewed against the design brief (7702 delegate + 4337 account, allow-listed ERC-7913 verifier, one-way lifecycle,
epoch/tag-bound proofs, EntryPoint-only rotate, receiver hooks, ERC-7201 storage, stated 7702 limits).

**Verdict: GO.** No critical, high or medium finding. One low finding (allow-list is enforced at bind time only),
the rest informational or cosmetic.

## Findings

### L-1 (Low): the allow-list is checked at bind time only, not at validation time
- **Location:** `PQDelegate7702._validate` (lines 186-199) vs `_bindKey` (line 160); README "Only vetted verifiers can be used".
- **Scenario:** storage survives re-delegation, but immutables come from whichever delegate deployment is active.
  `_validate` checks only `codehash == l.verifierCodeHash`, never `isAllowedVerifierCodeHash(l.verifierCodeHash)`. So:
  (a) a user who bound verifier V under deployment A, then re-delegates to a newer deployment B whose list drops V
  (e.g. because V was found forgeable), keeps validating with V under B. Re-delegating gives no protection, which the
  README's "each deployment carries an immutable allow-list" invites users to assume.
  (b) a previous delegate the user authorised (buggy or malicious) can leave a "sleeper" binding in the
  `pqwallet.delegate.v1` slot (mode, verifier, key, codehash). After the user delegates to PQDelegate7702 that binding
  is live, including a verifier that is not on any list (e.g. one that always returns the magic value). Case (b) needs
  a bad earlier delegation, which is within the accepted "EOA key controls delegation" limit, but the allow-list
  could have stopped it for free.
- **Fix:** in `_validate`, after the codehash check, add
  `if (!isAllowedVerifierCodeHash(l.verifierCodeHash)) return SIG_VALIDATION_FAILED;` (immutable reads, a few
  hundred gas). Under (a) this fails closed, so the user must re-delegate to A, rotate, then move to B. Document that.
  If you keep the current behaviour, change the README instead: "the allow-list is checked when a key is bound or
  rotated. A binding made under one deployment stays valid after re-delegating to another."

### I-1 (Info): the constructor does not validate its inputs
- **Location:** `PQDelegate7702` constructor (lines 82-88).
- **Scenario:** an all-zero (or all `keccak256("")`) list deploys a delegate on which `setPQKey` always reverts. That
  fails closed, so it is not a bypass, but it is a dead deployment. `ep == address(0)` gives an account that can never
  validate. A wrong `ep` is the real trust root: whoever controls that address can call `execute` / `rotateKey` /
  `enablePQOnly` at will. Users must check `entryPoint()` of the deployment they delegate to.
- **Fix (optional):** `require(address(ep) != address(0))` and require at least one usable hash. State in the README
  that users should check `entryPoint()` and the allow-list of the delegate address before signing the 7702 authorisation.

### I-2 (Info): `PQAccount` is a bench fixture and must not be used as a 7702 delegate
- **Location:** `contracts/PQAccount.sol`.
- **Scenario:** `publicKey` lives in plain storage slot 0, set by the constructor. Under 7702 the EOA's storage would
  have an empty key and there is no initialiser, so it is unusable (and not namespaced). It also has no codehash pin
  or allow-list on its immutable `verifier`. Neither is a bug for a CREATE-deployed bench account, but a reader may
  copy it.
- **Fix:** one natspec line: "Bench account only: no verifier allow-list or codehash pin; not a 7702 delegate."

### I-3 (Info): the key pointer's code is not pinned
- **Location:** `_bindKey` / `_validate`; README line 51.
- **Scenario:** for ETHFALCON the key is a 20-byte SSTORE2 pointer, and the verifier reads it with `EXTCODECOPY`. The
  delegate pins the verifier's codehash but not the pointer's. The pointer code is immutable in practice: it starts
  with STOP, the verifier checks the exact code size, and since EIP-6780 a contract cannot be destroyed and
  redeployed outside its creation transaction. A 23-byte 7702 designator fails the size check. So this has no
  practical impact. But the README says the vetted builds have "no storage access and no external calls" and leaves
  out that they read the pointer's code. The contract natspec says so correctly.
- **Fix:** add "reads only its own code and the key pointer's code" to the README bullet.

### I-4 (Info): no ERC-1271 `isValidSignature`
- **Location:** `PQDelegate7702` (no `isValidSignature`, no fallback).
- **Scenario:** after delegation the EOA has code, so verifiers that branch on `code.length` (e.g. Permit2) call
  ERC-1271. That reverts, so those approvals stop working for both owner and attacker. Verifiers that try `ecrecover`
  first (plain EIP-2612, OZ 5.x `SignatureChecker`) still accept the ECDSA key. The README's limit (c) covers those
  and is accurate.
- **Fix:** none needed. Optionally state "ERC-1271 not implemented" in the README.

### I-5 (Cosmetic, pre-public)
- `README.md:23` has the placeholder `⟨TBD: title + link when public⟩`. Remove it or replace it before going public.
- `README.md:63` has `<this repo>` and `cd pq-smart-wallet`. Make sure the directory matches the public repo name.
- The natspec cites internal review IDs ("blind reviews 1+2, M-1", "review 2, L-1", "blind review L-2"). Fine if
  `bench/BLIND_REVIEW_*.md` ship publicly. Otherwise they are dangling references.
- `Layout` field comments say "appended (never reorder ...)" while the header says no layout was ever deployed. Not
  wrong, just reads like legacy history. Optional tidy.
- The HYBRID ECDSA half signs the raw `userOpHash` (no EIP-191 prefix), so wallets must expose raw-hash signing for the
  EOA key. That is harmless here because the PQ half is also required, but worth one line for integrators.

## Areas checked and clean
- **Authorisation:** `setPQKey` needs `msg.sender == address(this)`, which only the EOA's own tx can satisfy. The only
  in-contract self-call path (`execute` → self) needs a validated UserOp, which UNSET cannot produce. `rotateKey`,
  `enablePQOnly` and `execute` are EntryPoint-only. `execute(self, rotateKey/enablePQOnly)` fails because
  `msg.sender` is then self, not the EntryPoint. Third parties who relay the user's 7702 authorisation cannot
  initialise the account.
- **EntryPoint trust:** v0.7.0 `handleOps` / `handleAggregatedOps` are `nonReentrant`. `delegateAndRevert` lets
  arbitrary code act as the EntryPoint, but it always reverts, so nothing persists.
- **Replay and domain separation:** the proof digest binds the tag (bind ≠ rotate), `chainid`, `address(this)` (the
  EOA under 7702), the verifier, `keccak(key)` and the current epoch. The epoch is read before `+= 1` and moves on
  every bind/rotate, so stale, cross-tag, cross-account and cross-chain proofs fail. UserOp signatures cover
  `userOpHash` (sender, EntryPoint, chain id, nonce). A PQ proof and a UserOp signature cannot stand in for each other
  without a keccak collision.
- **Lifecycle:** only UNSET→HYBRID (`setPQKey`, guarded by `mode == UNSET`) and HYBRID→PQ_ONLY (`enablePQOnly`, guarded
  by `mode == HYBRID`). `rotateKey` keeps the mode and rejects UNSET. No in-contract path back to UNSET or HYBRID.
  PQ_ONLY ignores the ECDSA part entirely.
- **Allow-list logic:** `isAllowedVerifierCodeHash` rejects `0` and `keccak256("")`, so unused zero slots and code-less
  addresses never match. An empty list fails closed. The `0xef0100` + length-23 check correctly catches a delegated
  EOA: EXTCODECOPY/SIZE return the designator, and EIP-3541 stops a real contract from starting with `0xEF`. The
  codehash is re-checked on every UserOp, and a code-less or changed verifier fails.
- **Immutables under 7702:** `entryPoint` and `ALLOWED_0..3` are read from the delegate's code, which is correct. The
  constructor writes no storage, so nothing is silently missing in the EOA's storage. The implementation contract
  itself cannot be initialised (no key for its address) and has no `selfdestruct` or `delegatecall`.
- **Return values:** verifier results need `success && ret.length == 32 && ret == magic`. Reverts, short or long
  returns and wrong values all fail. `_split` decodes through a staticcall to `decodeSig`, so malformed ABI returns
  `SIG_VALIDATION_FAILED` and never reverts. `ECDSA.tryRecover` (OZ 5.0.2) rejects a wrong length, high-s and the
  zero signer. The prefund call ignores failure, which is standard (the EntryPoint checks the deposit).
- **Reentrancy:** validation makes only staticcalls, plus the value transfer to the EntryPoint. `rotateKey` writes state
  after a staticcall only. `execute`'s callee can re-enter, but every state-changing entry point is EntryPoint-only
  and the EntryPoint is non-reentrant. The receiver hooks are `pure`.
- **Storage layout:** ERC-7201 slot recomputed as
  `0x13d7a65b60abf2ac939753bc3081e8b08507c8db711c69054eda5e39ca2ca400` and it matches the constant. `mode` and
  `verifier` share slot+0, then `pqKey`, `verifierCodeHash`, `epoch`. No inheritance storage (`IAccount` only).
  `PQAccount` uses plain layout, which is fine for its non-7702 use (I-2).
- **ERC-165 / receivers:** IDs `0x01ffc9a7`, `0x150b7a02`, `0x4e2312e0` are correct, and the hook selectors are returned.
- **Debug code:** no `console`, `forge-std`, TODO or FIXME in `contracts/`, README or LICENSING.
- **README claims:** "Research demo / Not audited / Testnet only" is prominent. The 7702 limits (plain tx,
  re-delegation, off-chain ecrecover approvals with EIP-2612 named) and the "no in-contract recovery" and "4337
  transport is ECDSA" limits are stated, and they match the code and natspec. Not overstated, apart from the
  allow-list wording (L-1) and the pointer read (I-3). The D7/D10 gate assertions are cited but not verified here
  (tests out of scope).
- **Licensing:** both contracts are `GPL-3.0-or-later`. Their AA v0.7.0 imports are `GPL-3.0`, as LICENSING says. The
  MIT `bench/src/IPQVerifier.sol` and OZ `ECDSA` are imported one way into GPL, which is compatible. Library versions
  named in LICENSING (AA v0.7.0, OZ 5.0.2) match the submodule tags. Both `LICENSE` (MIT) and `LICENSE-GPL-3.0` are
  present.
