# F-1 upstream package: MERGED

**Status: filed on 2026-12-13 as [ZKNoxHQ/ETHDILITHIUM#46](https://github.com/ZKNoxHQ/ETHDILITHIUM/pull/46)** (opened by the repository author with the patch and test below) and **squash-merged by the maintainers as `f04d3ed`** (authorship kept; they re-checked that the test fails without the fix). The notes below are the pre-filing verification.

Read-only verification, 2026-12-13:
- **Still present at upstream HEAD.** ETHDILITHIUM `main` HEAD = `06f38c1` = our pin. Measured: the new test fails on HEAD in upstream's own setup (their foundry.toml: solc 0.8.30, osaka, 10,000 runs). `pk||0x00` returns the magic value for both ML-DSA and ETHDilithium.
- **No branch has a key-length check** in the ERC-7913 `verify` (grep of every remote branch, including `for-audit` (2026-12-08), `perf/dot-kernels` and `mldsa-65`). This is a grep, so a check written in an unusual form could be missed.
- **Channels:** neither ETHDILITHIUM nor ETHFALCON has a SECURITY.md, and there's none at org level (`ZKNoxHQ/.github` holds only a profile). **GitHub private vulnerability reporting is ENABLED on both repos** (API: `enabled: true`). Issues are enabled.
- **Prior discussion:** no issue or PR about key length or pointer canonicality was found (45 items total; searched length / canonical / public key / pubkey / pk / 7913 / malleab). The closest is **#39** (closed), on whether setKey should validate the expanded key. A maintainer answered "No": key validity is the trust of whoever registers it. That trust argument would likely apply to F-1 too, which is why the draft frames it as **parity with ETHFALCON's own audit fix L-2** (#61, commit `488da0b`) rather than as a vulnerability.
- **Fix verified:** `0001-reject-non-canonical-key-length.patch` (+10 lines in src, plus a new test). The new tests FAIL before and PASS after. Their full suite passes with the fix (17 suites, 49/49), in a scratch clone at `06f38c1`. The patch also applies cleanly to our pinned submodule (checked with `git apply --check`, not applied).

Assessment before filing: this is low severity, not a forgery, and the sibling fix is already public in ETHFALCON. That makes a normal public issue or PR proportionate; a private advisory looks heavier than needed. Either channel exists.
