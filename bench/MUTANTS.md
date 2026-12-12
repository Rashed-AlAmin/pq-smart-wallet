# Gate mutation ledger

Each mutant is a deliberately broken verifier, run through the full gate. A mutant that passes a case it should fail is a hole in the gate.
Run: `forge test --match-path 'bench/test/mutants/*' --no-match-test gas_report`

| Mutant | Breakage | Expected to fail | Observed failing (2026-12-13, forge 1.10.1) | Hole? |
|---|---|---|---|---|
| M1 AcceptAll | returns true always | G2 G3 G4 G6 G7 G8 G9 A2 A3 A5 | G2 G3 G4 G6 G7 G8 G9 A2 A3 A5 | no |
| M2 NoLowS | drops the high-s check | G9 | G9 only | no |
| M3 AnyKey | ignores which key signed | G4 (+G7 zero pk) | G2 G3 G4 G7 G8 G9 A2 A3 A5 | no |

Not catchable by design: G1 (positive case), G10/G11 (properties, not rejections), A1/A4 (EntryPoint behaviour).
Each new PQ scheme adds at least an accept-all mutant and an ignore-key mutant here before its gas row is published.
