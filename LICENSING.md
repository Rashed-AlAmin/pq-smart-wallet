# Licensing

This repository is split across licences, because part of it builds on GPL-3.0 code.

| Part | Licence | Why |
|---|---|---|
| `contracts/` (PQAccount, PQDelegate7702) | **GPL-3.0-or-later** ([LICENSE-GPL-3.0](LICENSE-GPL-3.0)) | They import eth-infinitism account-abstraction v0.7 (`BaseAccount`, `Helpers`, `IAccount`, `IEntryPoint`, `PackedUserOperation`), whose files are marked `GPL-3.0`. |
| Solidity tests that import those contracts or the GPL `EntryPoint`, directly or through `bench/test/SchemeBench.sol`: `SchemeBench.sol`, the scheme benches, `Delegate7702.t.sol`, `mutants/*`, `probes/*` | **GPL-3.0-or-later** | Same reason. |
| Everything else we wrote: `bench/src/` (Harness, interface, ECDSA adapter), `AccessProbe.t.sol`, `mocks/`, Python/shell scripts (`bench/*.py`, `bench/*.sh`, `bench/report/*`, `bench/vectors/*`), `demo/` (except `demo/vendor/`), and docs | **MIT** ([LICENSE](LICENSE)) | No GPL code is included or imported. |
| `lib/*` (git submodules) and `demo/vendor/*` | **Their own licences, unchanged** | ZKNox ETHFALCON / ETHDILITHIUM / InterfaceVerifier: MIT · sstore2: MIT · OpenZeppelin 5.0.2: MIT · forge-std: MIT/Apache-2.0 · eth-infinitism account-abstraction v0.7: GPL-3.0 · `demo/vendor/` (ZKNox JS, vendored unmodified): MIT · noble (loaded from CDN): MIT. |

Each Solidity file's `SPDX-License-Identifier` header is authoritative for that file. MIT-licensed files may be combined into the GPL parts, since MIT is GPL-compatible, but not the other way round.

Note: the eth-infinitism files say `GPL-3.0` (the deprecated SPDX id). We use `GPL-3.0-or-later` for our files, which can be distributed under GPL-3.0 together with them.
