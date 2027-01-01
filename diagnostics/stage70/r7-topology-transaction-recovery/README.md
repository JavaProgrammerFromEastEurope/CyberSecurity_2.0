# R7 Mandatory Lifecycle — topology transaction recovery checkpoint

2026-12-08. Standalone read-only diagnostic only, not a runtime release. Parent 8a63f3c4e6c17f04baeee975c3fbc40c2c487613. No DAY08 or Stage71 opening.

## Native evidence intake

Three distinct full Darwin runs and two distinct verify-only exports. New attachments E4/E5/E6/E7/E8 all outer SHA-256 and CRC checked, three exact duplicates of E1/E2/E3 not double counted. New verify-only SHA256 6075dc485493eb3be2415b5302b3f713b1b01f9e573385937eb7a5c0f8091c54 (13541 bytes). New native SHA256 caa75bbda07e7e30e10e3bc6f2858d64914a31b781d44fd123abd66dc6d019f5 (55050718 bytes). All unique exports' internal manifests independently checked; receipts match original 203 archive pins. No claim that all 203 physical archives were locally available.

| Run | Functional | Strict suites | Strict cycles |
| --- | ---: | ---: | ---: |
| E2 | 1365/1365 | 137/138 | 2/3 |
| E3 | 1365/1365 | 137/138 | 2/3 |
| E7 | 1363/1365 | 112/138 | 1/3 |
| Combined | 4093/4095 | 386/414 | 5/9 |

E7 cycle strict 21/46, 46/46, 45/46; functional 454/455, 455/455, 454/455. Two functional errors: native inventory scope unverified; bounded command cleanup GROUP_SIGNAL_DENIED/DESCENDANTS_UNVERIFIED. Two absent positive suite binding sets preserved separately; no new accepted PASS. 765 journal transactions independently structurally checked (raw JSONL hash, sequence, deadline, receipt binding), not full native validator rerun or independent authority. 971 saved snapshot triples replayed, plus remote proofs, no exclusions or gate promotion.

Cumulative minimum untrusted rows 34,876 = inherited 7,903 + 851 + 26,122. Historical missing proofs 314 unchanged, two additional absent suite binding sets tracked separately. Repeated stable topology native ESRCH observations (59 + 1 in E7), one-sided observations and PGID disagreement still UNVERIFIED. No presumed ownership, birth/death or cleanup.

## Implemented and tested standalone diagnostic

candidate/reconcile_r7/topology_transaction.py adds full union, normalized PID roster, exact start identity, distinct topology disagreement and native denial classifications, digest binding. Every row and overall admission remains UNVERIFIED. No signals, process spawning, retries, or global gate change.

Three strict Linux fixture runs: 22/22 each, exit 0. Source SHA256 1f6d59e25b0aabd60d3cf2eb4eaf4125ba65f479a52312682e0302ef4c3c6b12; test SHA256 80935568cb3312afc307f96d4e3084b37db960b44366c3a5b2cdc94f491cf021. Both Git blob SHAs match locally tested files. Command: python -B -W error::ResourceWarning -W error::DeprecationWarning -m unittest -v test_topology_transaction.

Private local read-only capture helper tested 9/9 x3; actual Darwin capture not performed. Private original runtime patch is additive only, not integrated at production call sites. Raw private evidence, original runtime and local paths not published.

## Blockers and release gate

Original four delivery files match historical SHA-256. Exact runtime manifest bcf3aaa86fceca0f542c9d8f80c5feb664c680015ff7cbfcad97df3557fde965. Recursive hash-matching of locally available source/QA/checksum and native archives recovered 12/405 source files; 393 unavailable. Full runtime cannot be rehydrated here; original spawn_journal.py and tests recovered but dependent modules absent. Historic static audit 516 calls in 115 modules, 478 UNVERIFIED_ENTRYPOINT; not rerun on full tree. Full cumulative regressions 0/3; no new native run, no release ZIP or launcher. Preserve original bytes and all historical pins. The private capture helper exports only an exact 405-file runtime tree if its pinned manifest and all file digests match.

Historical 8/26 (30.77%), current 7/26 (26.92%), BLOCKED/NO-GO, R2 HOLD, G18 0/6, DAY08 NOT OPENED, Stage71 NOT OPENED. No CI or historical runtime changes. 
