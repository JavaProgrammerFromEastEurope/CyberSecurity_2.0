# F01 R35–R52 cumulative defensive qualification checkpoint

Previous published checkpoint: a2ae669b795939ee28101f73757e357fceed57a3 (R14–R34). This commit publishes evidence summaries and the exact R52 Python-source delta against the selected v0.17.0 wheel. It does not import the private cumulative archives, full application tree, launchers, credentials, or raw native evidence into Git. The patch is not applied to the existing Stage65 tree. Historical results below are retained reported results, not re-executed tests.

## Verified archive lineage

17 exact inherited archives, R35–R51, 708/708 manifest entries and immediate-parent pins checked. All historical failures remain in the cumulative private archives.

| Release | Manifest rows | SHA-256 | Retained result / scope |
|---|---:|---|---|
| R35 | 39 | 99d05481bd726779cc01b4465536c561e025c96a65f9396c200dbb2f772c2654 | Local optional RBAC, 36 tests |
| R36 | 11 | c382a9cbe51803e8137d3c99ef240947cd201718ccf6b81f346184cda62c288f | Reported native 12 tests; transport FAIL retained |
| R37 | 46 | dc8c525b85d223c5f7ca61cc571c12926095152c086ff6db1e0ac4b053ab4962 | Mandatory selected RBAC, 54 local tests |
| R38 | 23 | 233d409d2526b171394e1b5a18fbab1748185f28a53947858792346d05f08d66 | Readiness and requirements audit |
| R39 | 22 | a0fb95ce0c20919a5b041ad46f156010cc654d09bfc6ec5e65a2f12b018f91a1 | Reported native 18 tests |
| R40 | 52 | f2b5330ca0a0f0327ef210af51778914ab61bfaaba0b26e7f93c609d0c6e83c0 | Private configuration, 54 local tests |
| R41 | 26 | 1b31c6556e49aa3e458708889471b212a65fdda96c91593ee832c7f1cb2e09c6 | Reported native 18 tests |
| R42 | 95 | 353659f119f133d206da5714acfd5b5fdaf09e3bfe8c920075604edd38623b72 | Workspace and persistent SQLite, 54 local tests |
| R43 | 27 | d5984b20244c364d24b4334061df1ad11c2e1e2a2998d6445b82233764c0625b | Reported native 18 tests |
| R44 | 66 | e76f401f52ae05abc99c078a402cf60137061164b5399f08a509fdf466c7771d | Lifecycle and backup, 54 local tests; first FAIL retained |
| R45 | 27 | f74f907f0e89c4afb5d080ab98334e60970a30be11005994e7283be14b4e3ca9 | Reported native 18 tests |
| R46 | 65 | 5741b92867da75ce5c59f02ba8ab330129cbfda23dfc41998e582ec90008bbd2 | Selected integration, 54 local tests |
| R47 | 29 | 9c59ac6470f19c01e26dbc10c351851d633ef94dcb8c650b50f22ed8e1857e9c | Reported native 18 tests |
| R48 | 72 | 02171c4033797cc3913211770343ff488f45cae4666fb431b158887f56892726 | Selected crash recovery, 45 local tests; 42 SIGKILL receipts |
| R49 | 27 | a549ab0a88305a73605154fbd3dc1c5b1f370d6a7898fbd55d76200ae8704e75 | Reported native 15 tests, 14 SIGKILL receipts |
| R50 | 73 | 4dc9b776437668461d6935efde420ab02e7025c85a948dca7425d45da73e9b2c | Unified generation storage, 45 local tests, two old-wheel migrations |
| R51 | 8 | 8c3aa56cf26d81c918172a5d806016e11f2286306c2edb216bab94028bc4d0ed | Reported native 15 tests, 12 installer steps |

## R52 v0.18.0 — mandatory selected repository path

Three separate fresh non-root Linux x86_64 installations; 45/45 newly executed targeted tests, 33/33 installer steps, 192/192 RECORD checks and 162/162 wheel-file pins before/after. Ten synthetic transport classifier tests passed, not native evidence. Wheel and launcher rebuilt byte-identically.

Repository create and transition now persist verified unified SQLite generations; old schemas are transient compatibility projections and retained signed evidence, not live authorities of these selected interfaces. Legacy CLI write/report interfaces are denied. Original database is preserved. New candidate publication is no-overwrite. Tested wrong policy, invalid revision, altered config, wrong predecessor pin, invalid path, existing destination, restore and repository read. Version-format fixture transition from 0.17.0 tested; not a new native live migration. Existing archived generations remain importable.

Wheel SHA-256: 4692a9f075e1edb32c8acb1d10d68bc3fe6e2f9dab46ae0c080dcdbd9cdb81c0.
R52 source patch SHA-256: e93e59db7e390dc42c89b4ab0888916706fcaa567d476fc37dc6716124a55a6c.

No full-product requirement is newly closed. F01 diagnostic 82%, gate 60%; PR diagnostic 32.74%, 15/28 partially covered, 0/28 complete. PR02 50%, PR03 80%, PR21 50%, PR27 25%, F01-10 40%. Original full product absent. Native R52 pending. No new SIGKILL or power-loss qualification for R52, no independent anti-rollback root, OS enforcement, encryption or full original product integration. Existing libraries remain compatible and callable separately. No scanners, listeners, AWS or policy changes. Stage71 HOLD. Production BLOCKED/NO-GO.
