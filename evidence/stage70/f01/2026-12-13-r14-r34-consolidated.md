# F01 R14–R34 consolidated evidence checkpoint

One catch-up commit at the user's explicit request; no retroactive timestamp. Previously published R11–R13 evidence not duplicated.

All 20 cumulative release archives R14–R33 were checked in this intake: external SHA-256, CRC, 536/536 manifest entries, and 20/20 byte-identical immediate parent links (including R13). Historical test results below are retained reports, not newly executed tests.

| Release | Manifest | SHA-256 | Verified scope / inherited result |
|---|---:|---|---|
| R14 | 15 | 780058c77192d51c9204f2f23284aa16d2ec58c31362346a6d50722541bf5649 | Diagnostic intake, 4 local checks; R13 native failure retained |
| R15 | 30 | dbc13f511d91ba5d771a3bf04c10366f0da2c95027b67d85578a6220d21e23f8 | Wrapper template diagnostic and 45 local tests |
| R16 | 32 | fafd4129ddb261e65267c1cd36d5a7ed89e6162a8bc11952b51c62f9e1af2eec | Cache diagnostics, 36 local tests; R15 native failure retained |
| R17 | 34 | 44b44ff6e6b1720d00a98f1c1e2abdff9b7702d7688e932f1816f74b7345591d | 45 local tests; exact bytecode reproducibility candidate; R16 native failure retained |
| R18 | 9 | 88ec051fbd338c0ee48655693f131aba60f40229aaf4c6c8b1a52442cace4761 | Reported native 7/7 caches, 11/11 source pins, SQLite and dependency metadata |
| R19 | 48 | 6860bbf1d2648139c30b4e0cbb14d088fdea45cf1db27c65c1f62d02fac6564c | 3 local installs, 15/15 tests, 102 RECORD checks |
| R20 | 10 | 0dadb4f760ae507cb4fb020231f63fde3f782e98abfb3e7f5b0e5e00a72b19d7 | Reported native v0.2.0: 7 steps, 5 tests, 34 RECORD checks |
| R21 | 35 | 25891f304482c8cd5b94c027b88de4e3b3c16135c9d13ebe183add896bcc9f1b | 3 local installs, 30 tests, 108 RECORD; backup/restore and reporting |
| R22 | 11 | 4e97d2949984ab6a887974cb32196aea330de10c3bd99ec3f0157c31e264979d | Reported native v0.3.0: 7 steps, 10 tests, 36 RECORD |
| R23 | 39 | 4852954085d740bca46a7e90f71fa9ce9f0fc168d1dbda98519495332f789ee2 | 3 local installs, 36 tests, 114 RECORD; WAL backup, migration, crash recovery |
| R24 | 10 | cea61263c285c84e533aad80654a810f804211b4875f9f90691775f5d488af4f | Reported native v0.4.0: 7 steps, 12 tests, 38 RECORD |
| R25 | 57 | 0ebb1e6aad5d74bf2ecaaf3fb6e8c8a6567b6fa69066693dec0a965df2faa992 | 3 local installs, 48 tests, 120 RECORD; Ed25519 and local trust registry |
| R26 | 12 | 7895eb453c81e3addd5a9df4f520c474081143d37d2621aea459e1515f1db719 | Reported native v0.5.0: 7 steps, 16 tests, 40 RECORD |
| R27 | 42 | 070bb18de5275d6a5658a08bcb17a9de1bf61915b30e0751d27e8c878f4d59e9 | 3 local installs, 48 tests, 126 RECORD; normalization and risk analytics |
| R28 | 11 | a00fcab09f8740c2d4d2dbaad440a2bcff5b26834675e7a8636cf9f3e84a2e29 | Reported native v0.6.0: 7 steps, 16 tests, 42 RECORD |
| R29 | 41 | 84f9fd727f710b3b198c6c2aa3b9e61a266a931fdc333be4d686843842d4c606 | 3 local installs, 48 tests, 132 RECORD; remediation and SLA |
| R30 | 11 | dafc54daedc19418079e25a295c42a510479e2b4a756e64d665a29b56dbd4f5a | Reported native v0.7.0: 7 steps, 16 tests, 44 RECORD |
| R31 | 41 | ff7db933bfbf268be80b4f22bc49859d20695f1acf88a0efb4083e519acc631b | 3 local installs, 48 tests, 138 RECORD; four-format aggregate client reporting |
| R32 | 11 | 53636356912ec6aca05b18f6157218a6b7ef8b69ed9e6736385b4e61a81c8a0c | Reported native v0.8.0: 7 steps, 16 tests, 46 RECORD |
| R33 | 37 | d96837894ecba077928f6037a83e683bac36099bd21f94f20bdd49b3d1eb6c88 | 3 local installs, 48 tests, 144 RECORD; offline read-only dashboard |

## R34 native intake of R33
User-provided Evidence SHA-256: 3168dcac4e7c3f6ea6ec088291eade49cbce601fd01246b1e5ffc095ca003766. CRC and outer 3/3, guest 22/22 manifest verified. Installer and wheel pins matched R33; embedded test and acceptance source matched archived source. All seven step receipts exit 0. 16 exact test IDs passed, matched smoke.py. 48 reported RECORD checks and 38 reported wheel file pins before/after. Linux ARM64 Python 3.14.8; selected defensive v0.9.0. Transport exit 4 remains review-required, not full production acceptance. No reviewer execution or independent attestation.

Benefit: local reporting and observation/risk/SLA summaries can be inspected through an offline read-only interface; reported tests reject write operations and invalid or tampered reports.

Historical native exit 5 CLI wrapper/cache mismatch, diagnostic exits, local transport exit 126, and consent denial are retained in the private cumulative archives; not converted into passes. No raw evidence, secrets, host details, or application source binaries published by this documentation checkpoint.

F01 6/10; DAY08 7/26; NT-04 0/8; G18 0/6. Full product/TZ conformance unmeasured. No HTTP or RBAC acceptance, independent custody or anti-rollback guarantee. AWS not used. Stage71 HOLD. Production BLOCKED/NO-GO.
