# Gate mutation ledger

Each mutant is a deliberately broken verifier run through the full gate. A mutant that passes a case it should fail is a hole in the gate.
Run: `FOUNDRY_PROFILE=bench forge test --match-path 'bench/test/mutants/*' --no-match-test gas_report -j 1`
Observed 2026-12-13, forge 1.10.1.

| Mutant | Breakage | Expected to fail | Observed failing | Hole? |
|---|---|---|---|---|
| M1 AcceptAll (ECDSA) | always returns the magic value | G2 G3 G4 G6 G7 G8 G9 A2 A3 A5 | the same 10 | no |
| M2 NoLowS (ECDSA) | drops the high-s check | G9 | G9 only | no |
| M3 AnyKey (ECDSA) | ignores which key signed | G4 (+G7 zero pk) | G2 G3 G4 G7 G8 G9 A2 A3 A5 | no |
| M4 BoolTrue | returns `bool true` instead of the ERC-7913 magic value | G1 (must be rejected, not trusted) | G1 G10 G11 A1 A4 | no |
| EF1 AcceptAll (ETHFALCON) | always returns the magic value | G2 G3 G4 G6 G7 G8 G9 A2 A3 A5 | the same 10 | no |
| EF2 FixedKey (ETHFALCON) | verifies against key 0 whatever key is passed | G4 | G1 G4 G7 G10 G11 A3 | no |
| EF3 RevertIsValid (ETHFALCON) | treats a verifier revert as success | G6 G7 A3 | G6 G7 A3 | no |
| F1 AcceptAll (Falcon-512) | always returns the magic value | G2 G3 G4 G6 G7 G8 G9 A2 A3 A5 | the same 10 | no |
| F2 FixedKey (Falcon-512) | verifies against key 0 whatever key is passed | G4 | G1 G4 G7 G10 G11 A3 | no |
| D1 AcceptAll (ML-DSA-44) | always returns the magic value | G2 G3 G4 G6 G7 G8 G9 A2 A3 A5 | the same 10 | no |
| D2 FixedKey (ML-DSA-44) | verifies against key 0 whatever key is passed | G4 | G1 G4 G7 G10 G11 A3 | no |

**Hole found by a real verifier, not a mutant:** the original G7 (truncate 1 byte) passed for a verifier that ignores the key length, unless the key happened to end in `0x00`. Fixed by adding the deterministic `+0x00` / `+0xff` cases. See FINDINGS.md F-1. Lesson: a gate case that depends on a random-looking fixture byte is a 1-in-256 coin flip.

Also checked: G5 fails if the KAT result file names a different upstream commit (negative control run 2026-12-13).
Not catchable by design: G1 for a reject-all mutant is caught, but G10/G11 are properties, not rejections, and A1/A4 test EntryPoint behaviour.

## PQDelegate7702 (our own contract), `python3 bench/mutate_delegate.py`

Each mutation is applied to `contracts/PQDelegate7702.sol`, the D-gate runs, then the file is restored. Observed 2026-12-13:

| Mutant | Breakage | Caught by |
|---|---|---|
| DM1 | HYBRID skips the ECDSA check | D2 |
| DM2 | setPQKey ignores the PQ proof | D1 (both) |
| DM3 | setPQKey ignores the mode (re-bind allowed) | D5 (both) |
| DM4 | execute also callable by the EOA itself | D2, D4 |
| DM5 | PQ_ONLY still accepts ECDSA alone | D4 |
| DM6 | bind digest omits the account address (cross-account proof replay) | D1 replay |
| DM7 | setPQKey callable by anyone | D1 |
| DM8 | killswitch callable directly by the EOA | D5 |
| DM9 | UNSET accepts a decoded ECDSA-only op | D3 unset, **after a fix**: the first DM9 was unrealistic (it read raw signature bytes, not the decoded ECDSA part) and was not caught. The realistic version is caught only after D3 also tries an ECDSA-only op. |

After the blind-review fixes (M-1, L-2, L-3), with the full ledger re-run on the fixed contract:

| Mutant | Breakage | Caught by |
|---|---|---|
| DM2 (now in shared `_bindKey`) | bind AND rotate skip the PQ proof | D1 (both), D9 |
| DM10 | no verifier EXTCODEHASH check in validation | D8 |
| DM11 | `rotateKey` callable by the EOA itself | D9 |
| DM13 | `rotateKey` allowed in UNSET | D9 unset |
| DM14 | no ERC-721 receiver hook | D11 |
| DM15 | ERC-1155 batch hook returns the wrong value | D11 |
| DM16 | validation reads another contract's storage (EntryPoint nonce) | D12 (both) |

15/15 caught. L-1 is documentation plus a DOCUMENT case (D10 asserts the limit still exists), so it has no "remove the fix" mutant.

**Vacuous-pass caught while adding D9:** the first negative rotation tests ("bad proof leaves the key unchanged") passed because the UserOp ran out of gas (callGasLimit 200k < a 1.4M PQ proof check), not because of the check under test. They now assert the exact revert reason via the EntryPoint's `UserOperationRevertReason` event, and callGasLimit is 3M.

After blind review 2 (allow-list, delegated-EOA reject, epoch and tags), with the full ledger re-run on the final contract (`python3 bench/mutate_delegate.py`):

| Mutant | Breakage | Caught by |
|---|---|---|
| DM17 | no allow-list check in `_bindKey` | D13 |
| DM18 | delegated EOA accepted as a verifier | D14, **but only through the error selector**: the allow-list still refuses it (`VerifierNotAllowed`), so this check is defence in depth |
| DM19 | epoch missing from the proof digest | D15 |
| DM20 | epoch never incremented | D15 |
| DM21 | rotation uses the bind tag | D15 (bind-tag proof case) |

**20/20 delegate mutants caught.** After blind review 3: **DM22**, which drops the allow-list re-check in `_validate`, is caught by both D16 cases. The final run includes DM1–DM16 re-pointed at the current code (DM2 and DM6 now target `proofDigest`).

**Correction (2026-12-14):** re-running the ledger after the ETHDILITHIUM bump showed **DM9 NOT CAUGHT** (20/21). Since blind review 3, `_validate` runs the allow-list re-check before the mode branch, so in a fresh UNSET account (no verifier, zero code hash, never listed) the mutated code still fails, and D3 could not tell it apart. The mutant does change behaviour when UNSET storage still holds a listed verifier (for example, left by an earlier delegate). New case `D3_unsetWithLeftoverBindingRejectsEverything` covers that: it passes on the real contract and catches DM9. **21/21 caught** again; the contract itself was not changed.

Caveat: these mutants were written by the same author as the contract and the tests, so they share that author's blind spots. Blind reviews 1 and 2 (bench/BLIND_REVIEW_{1,2}.md) were independent. Another blind review is planned before go-public.
