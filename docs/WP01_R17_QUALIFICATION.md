# WP01 R17 — Offline CLI semantic acceptance candidate

WP01 **BLOCKED_PARTIAL**; WP02 **NOT_OPENED**; production **BLOCKED/NO-GO**. No acceptance gate has been weakened.

## Source changes and evidence

The Git source matches all 90 Python modules in the exact R17 wheel, with two changed modules relative to the R15 publication: `src/cybersec/analytics.py` and `src/cybersec/cli.py`. R17 rejects invalid, empty, or reversed explicit report time ranges before repository initialization and output publication; parses stored timestamps in filtered windows; normalizes offsets to UTC. Naive timestamps are UTC; date-only upper limits include the entire UTC day. These are engineering choices, not independent acceptance. The initial two installed-wheel failures remain in the private cumulative archive. R16 strict trace-review code and R17 offline contract tests and runner are recorded under `qualification/wp01/` with their original relative structure. These references require the exact original cumulative bundles and installed wheel for qualification. R16 qualified six previously retained traces without rerunning native tests. R17 has 42 targeted cases plus five changed-dependency cases per cycle; three strict installed-wheel cycles each passed 47/47 (141 new local executions), increasing cumulative selected PASS to 3063, including 978 historical Native PASS. 54 historical scoped strace reviews are retained. R17 native 141 and six new trace reviews are pending. The 68 CLI leaves are reconciled (48 newly targeted, 20 retained); F01-09.05 is **not** formally closed. See the exact semantic matrix and scope limits in `qualification/wp01/r17/CLI_SEMANTIC_ACCEPTANCE_R17_68.tsv`.

## Exact artifact pins

- R16 cumulative: `38310a5199af021806656a9f4c61ec80c9ae570c883c4aaf40be4e797034725e`
- R17 cumulative (9,574,769 bytes): `0af125992b71891d305219abc1035c6b177f1f5299f518cf5dcd3bc8d1f8bf86`
- R17 installed wheel, three reproducible builds: `7d32dd0eee30261a3840e177da87e3793899e4c13a6cb05ca28510811920efb0`
- R17 user structural log (574 bytes): `bffa937b0b25bb9079a6981d7b3264989a69d20da9e95bdac9a39f991e8016a4`

The 2026-12-20 user log is byte-identical to the expected structural result. Structural integrity PASS, `gate_exit=2`; no new Native PASS, no independent host/release attestation. The log does not identify a host or contain an archive hash or independent signature. The intake receipt records the independently performed local archive/wheel digest checks separately from the reported log.

The cumulative private qualification materials preserve all previous FAIL and the exact 233 RTM, 38 F01, 68 CLI and 26 configuration rows. The public Git publication is source and reference material, not the complete archive. No raw user traces/logs, historical archives, wheel binaries, or private custody identifiers are published. The existing CI workflow remains unchanged; its results are not native qualification. No scanner execution or new native qualification runs were initiated to prepare this publication.

F01 scoped: 33/38 (5 technical gaps, 13.16% remaining); historical formal: 29/38 (9 gaps, 23.68% remaining). Project work-package count: 1/18 closed (94.44% remaining by count); engineering effort percentage is unknown. Independent release binding remains pending. No new formal credit.
