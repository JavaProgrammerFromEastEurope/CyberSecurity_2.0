# R7 Mandatory Lifecycle — repeat intake recovery checkpoint

Date: 2026-12-07. Parent: ff8bf7e0bc19146f201928a4a23523b09419ba8e. No release or stage opened. This is a sanitized metadata audit and standalone read-only diagnostic, not Mandatory Lifecycle runtime.

## Recovery result

- Entire library listing: 524 ZIP/command/Python objects, 6 pages, no listing warnings. The project folder alone contained 448 objects over 5 pages.
- Historical names: 203/203 matched across the library; 191 in the project folder and 12 elsewhere. No missing exact names in the complete listing. See dependency_metadata.json.
- 0/203 independently verified archive bytes in this execution. The names and sizes are metadata, not content proof. Three reuploaded source/QA/checksum metadata sizes match the historic console receipts; five reuploaded binary materializations returned HTTP 403. Five generated originals and five priority root files returned no authorized raw-byte materialization path. The exact runtime directory is absent.
- Original spawn_journal.py and test_spawn_journal.py were not recovered. User-reported 12/12 prior PASS not rerun. PID 28937 attribution, 516 calls in 115 modules, durable lifecycle integration, fork/waitpid and negative SIGKILL runtime tests remain OPEN. Full cumulative Linux regression 0/3 started/completed; no native run; no new release archives or embedded launcher.

## Standalone diagnostic

r7_preflight.py reads only selected roots, verifies the pinned checkpoint discovery index, compares archive sizes/SHA-256 and ZIP CRC against independently trusted pins, rejects missing/contradictory pins, conflicting duplicates, unsafe/special ZIP members and symlink archive files. It does not extract, hydrate, execute, modify runtime, or authenticate native proofs. The optional JSON adapter is NOT the original manifest; its digest must come from an independent trusted channel. Without the full trusted pin set the result remains BLOCKED; even full outer verification cannot raise production admission. The latest evidence is an additional separate intake requirement. Its size is library metadata; its SHA-256 is the historical console receipt. No new trusted pin derived from candidate bytes.

### Local Linux fixture QA (not runtime QA)

| Run | Tests | Exit | Elapsed |
| --- | ---: | ---: | ---: |
| 1 | 22/22 | 0 | 0.028 s |
| 2 | 22/22 | 0 | 0.020 s |
| 3 | 22/22 | 0 | 0.019 s |

Command: python -W error::ResourceWarning -W error::DeprecationWarning -m unittest -v test_r7_preflight

Source SHA-256: 648a188c446a1dfa0acfac5ee81495fd01edf9ecdfe6b7268b3db746ea83cc5b
Test SHA-256: 2008f1db81fdf4dbb86ebca953775b6857f35037691500334143a218ddb61169

Source Git blob: e461455f43d07c26972588d6c0bef2cdab2df3b3
Test Git blob: 2b50ba3857421aec0090d00941cd97f7ca044a86

Both published blob IDs equal the locally tested files. The raw local test logs remain separate, not substituted for runtime evidence.

## Running read-only on a permitted machine

Download the original checkpoint at the pinned parent commit as checkpoint.md, then run:

    python3 r7_preflight.py --index checkpoint.md --root "$HOME/Downloads" --root "$HOME/Documents/CyberSecurity_2.0" > R7_OUTER_PREFLIGHT.json

Without the independently authenticated complete pin manifest, exit 4 is expected. Exit 0 means OUTER_BYTES_VERIFIED_ONLY, never production readiness. Keep the report private if it contains local paths. Nested archive manifests, overlay precedence, actual runtime and native evidence still require original launcher verification. Default unpacked limit 2 GiB and 100000 entries; resource-limit failures are not bypassed.

## Unchanged admission

Historical 8/26 (30.77%); current 7/26 (26.92%). 6,739 untrusted rows and 314 missing proofs unresolved. G18 0/6. BLOCKED/NO-GO; R2 HOLD; DAY08 NOT OPENED; Stage71 NOT OPENED. No new accepted PASS. No CI or historical runtime changes. Preserve all originals and negative evidence. Next action: restore exact bytes and authoritative historical pin manifest, then original runtime integration, full audit and three full strict cumulative regressions before creating three ZIPs under 10 MB and an embedded launcher.
