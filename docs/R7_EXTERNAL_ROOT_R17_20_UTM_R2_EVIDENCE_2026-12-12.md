# Stage70 R7 — R17.20 Independent Journal Origin / Ubuntu UTM R2 evidence checkpoint (2026-12-12)

Scope: public aggregate evidence checkpoint for External Root Software criterion 7. The private cumulative candidate source and raw evidence remain outside this public repository. This is not a production deployment, independent certification, or a new Stage.

## Candidate and evidence identity
| Private artifact | Bytes | SHA-256 |
|---|---:|---|
| R17.20 Independent Origin release | 9884308 | 579deb0e7e67ba7a18e8e40ca6d2f3fd0e11017a88e8cd7daf65e6a50b32eb7c |
| UTM Automation R2 | 9972539 | e1b70ab21b4a233af009183e0d56f10872eb94985c8cdf0988e72f5e47be06e2 |
| Initial UTM evidence (failed matrix) | 16049 | d99014b2c6e5c7c49ef1510f316d49e7da3753537f0bdd756bebe9939e01bccd |
| UTM R2 evidence | 22220 | 85bc5a18110110679149b9e16959c6e2c832dc3ff43573e3880fe80fcd0ebed6 |
| macOS candidate evidence | 11166 | 9ae7534424dbe14dc7a6040d03ab2c19e08e5a7bf3e540d89cb869993624b6e7 |
| Local Linux candidate evidence | 19336 | c0d083c40740214a9fc482f0d69c6dc4722be62d416c19ea941236bd7a9c25ed |

Both distinct UTM exports match supplied outer checksums. Nested CRC 6/6 and manifest SHA-256 40/40 matched. Duplicate initial export not counted. Successful Linux, Darwin and UTM reports contain the release's exact PLAN and EXECUTION_PINS; all 77 reported before/after pins agree within each report. These are evidence consistency checks, not independent remote attestation.

## Functional results
| Environment | Strict cycles | PASS / planned | Credit |
|---|---:|---:|---:|
| Local Linux LAB | 3/3 | 33/33 | 33 |
| Darwin unprivileged LAB | 3/3 | 9/33 | 9 |
| Initial Ubuntu UTM | 0/3 | 9/33 (24 FAIL) | 0 |
| Ubuntu UTM R2 | 3/3 | 33/33 | 33 |

The initial UTM matrix failed at provider import during cross-UID setup; the R2 transport corrected source preparation umask from 077 to 022 without changing the pinned release. R2 observed three cycles of 11 tests, each exit 0, controller exit 4 (REVIEW_REQUIRED). Guest reports Ubuntu 26.10 ARM64, systemd PID 1 and enabled AppArmor; no matching test-UID processes before or after. Snapshot confirmation is user-reported, not attested.

Candidate tests cover separate signer process and UID, key custody denials, policy substitution and change denials, mandatory Journal API policy, signed handoff/live recovery, unauthorized intent denial and legacy CLI rejection. AppArmor availability does not establish enforced confinement of these services. Transport and test environment observations do not establish independent administration or native deployed application execution.

## Cumulative status
- Inherited R17.19: 2520 successful executions / 251 methods.
- R17.20: +75 successful executions / +11 methods across the three accepted LAB environments; cumulative 2595 / 262. UTM adds executions, not unique methods. Failed runs, transport-only tests and duplicate files are excluded.
- Three-environment matrix: 75/99; 24 privileged Darwin cases remain unexecuted. Ubuntu is not a substitute for Darwin.
- S1 historical PASS; S2 historical compatibility PASS, full application compatibility not established; S3 review required; S4/S5 partial; S6 open.
- Criterion 7: PARTIAL, formal acceptance 0%; conditional work credit 20/60 hours (33.33%), not measured elapsed time.
- Effective DAY08 closure: 7/26 (26.92%). NT-04 0/8; G18 0/6; R2 HOLD; DAY08 and Stage71 NOT_OPENED; production BLOCKED/NO-GO.
- Next: independently administered trust domain, mandatory runtime integration, actual OS-enforced confinement, remaining Darwin cases and independent acceptance. No AWS or TPM used.

No raw logs, source archives, SSH configuration, credentials or private keys published. No new functional tests executed by this documentation commit.
