# WP01 R26.1 — Original product installation evidence checkpoint

Date: 2026-12-22. Qualification checkpoint only; no application release or production admission.

## Cumulative qualification

| Measure | Result |
| --- | --- |
| F01 accepted subcriteria | 33/38 (86.84%) |
| Complete F01 groups | 7/10 |
| Newly credited in R26.1 | F01-08.05 |
| Historical selected PASS / native PASS | 4164 / 1377 (unchanged) |
| Qualified scoped traces | 75 (72 inherited + 3 new) |
| Original 2.45.0 installation on Ubuntu ARM64 | 3/3 |
| Installation checks | 21/21 |
| Installed RECORD entries | 300/300 |
| CLI inventory | 68 leaf commands, 78 nodes, 153 argument declarations |
| Validator regressions (reported) | 3 × 26 = 78/78, separate from product tests |

R26 recorded 32/38 and R26.1 credited one further criterion after native evidence intake. The three installations, scoped traces and validator tests are not additional product-test credits. The source reports preserve differences in diagnostic/help text hashes across Python versions; semantic handler coverage and full configuration execution are not claimed. Native hardware/host independence is not established by these logs.

## Artifact integrity

The cumulative intake ZIP and original native evidence ZIP were independently checked against supplied SHA-256 files; CRC and internal manifests were checked. The intake embeds the matching native archive and a matching R26 archive.

| Artifact | SHA-256 | Manifest |
| --- | --- | --- |
| WP01_R26_1_Native_Evidence_Intake.zip | `c5f0470eaec5cc017b11526e68670cb1bb6a972f3e8b3136a5ae8266a44100d2` | 40/40 |
| CyberSecurity_2.0_Accelerated_Roadmap_WP01_R26.zip | `f041d33cd193f6ca81a352f7a80c6b64b424606f0ca516f0328c255414ca7e1f` | 486/486 |
| WP01_R26_NATIVE_EVIDENCE_XQU9itbG.zip | `1ba8e3edfb06f3eab7685d8dae741a6061ff66b4bd30fc2acb4fe973e7c2a71a` | 98/98 |

Original installed wheel digest: `21b0ba768245025c7ca3e16caf085d51baed861f92b8161dca0cb135f8145292`. Prior signatures apply to the historical R23.1 candidate only. Raw archives, logs, receipts, keys and private data are not included in this repository checkpoint. No native test was rerun for this commit.

## Open acceptance criteria

- F01-07.05: independent release binding
- F01-09.05: handler semantics and observed effects
- F01-10.03: configuration defaults
- F01-10.04: configuration error matrix and precedence
- F01-10.05: comprehensive unintended-write audit

WP01: BLOCKED_PARTIAL. WP02: NOT_OPENED. Stage71: HOLD. Production: BLOCKED/NO-GO. This documentation does not modify product code, CI, earlier evidence, or formal gates.
