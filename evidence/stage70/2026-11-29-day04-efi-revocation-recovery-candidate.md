# Stage 70 DAY-04 WP10–WP12 — Canonical Runtime Verification & EFI Revocation Policy Recovery Candidate

Date: 2026-11-29. Status: **BLOCKED/NO-GO**. This is a release/evidence record, not a runtime source import or production acceptance.

## Candidate

- Bounded read-only EFI policy capture: 14 allowlisted variables, 512 KiB per variable, 2 MiB aggregate, 2048 inventory entries.
- Exact bytes, attributes, size, SHA-256, inventory binding and paired policy observations. ENOENT is not evidence of firmware capability absence.
- Historical baseline binding and diagnostic SBAT generation comparison; no inference of firmware admission.
- Mandatory immutable external predecessor checksum archive. Missing or tampered dependency rejects before laboratory execution.
- Preserve canonical Mac/Linux composition and previous signed Ubuntu EFI package provenance.

## Regression and evidence record

| Check | Result |
| --- | --- |
| Full local strict regression, round 1 | 1359/1359 PASS |
| Full local strict regression, round 2 | 1359/1359 PASS |
| Full local strict regression, round 3 | 1359/1359 PASS |
| Total test executions | 4077 PASS; 0 FAIL, 0 SKIP, 0 TIMEOUT |
| Suites per round | 36 |
| New targeted tests / clean restore | 40/40 PASS each |
| Missing / tampered external dependency | Both exit 1; negative receipts retained |
| Final local launcher preflight | Exit 0 |
| Historical and new manifest checks | 5539 + 388 = 5927 |
| Historical evidence ZIP / manifests | 31 / 663 |
| Previously observed Mac fixture tests | 358 (not new tests) |
| New real Ubuntu policy capture | NOT_RUN |

Strict Python warning policy: SyntaxWarning, ResourceWarning and DeprecationWarning as errors. Archive SHA-256 and CRC and regression summaries were rechecked before this documentation commit. The tests were not rerun for this commit.

## Immutable release objects

Prefix: `Stage70_DAY04_WP10_WP12_OS_MAC_AUTHORITY_CANONICAL_RUNTIME_VERIFICATION_AND_EFI_REVOCATION_POLICY_RECOVERY_CANDIDATE`.

| Suffix | Bytes | SHA-256 |
| --- | ---: | --- |
| _SOURCE_LT10MB.zip | 9999904 | 1819ccdeee8bd2f0d087cce5b4ec51d12c9d4ab553fabceee862359a4628b0f4 |
| _QA_AND_EVIDENCE.zip | 9992443 | 927e2916c97bcbe96c6a68cebff4b986caacecca6c0ad4f976924ce50e8c9e58 |
| _SHA256_CHECKSUM.zip | 779093 | acbe460d0b787a8918b6381578e8b6ab2b9eb18cf990651db09880bd599ae08e |

Mandatory historical dependency:
`Stage70_DAY04_WP10_WP12_OS_MAC_AUTHORITY_INDEPENDENT_EFI_SIGNATURE_VERIFICATION_AND_POSTBOOT_CAPTURE_RECOVERY_CANDIDATE_SHA256_CHECKSUM.zip` (9890005 bytes), SHA-256 `59be45e0185d83a8ba25c99d00e5af23596f333ef26c90de5f8c33934a917cc1`.

Launcher: `Run_DAY04_REVOCATION_Verified_Archives.command`, SHA-256 `2a608af4b29bd1e6c7e93cae439451a3dc2fb979757918958343bf0c3f918913`.

Local final preflight log SHA-256: `12cf939b7efcd1d6dbfa9750d498aaa478e774447d853e8bb8a1dbb7f980ed59`.

Historical baseline evidence archive SHA-256: `bd5baa7a592cfe5246abe76991914ce0174205cb258528275f8442d475c2a299`.

Artifacts and historical evidence are retained in the project library outside this public repository. All three new ZIP files are individually under 10,000,000 bytes. SOURCE and QA are byte-identical aliases of the predecessor; the checksum ZIP carries the new delta and references. Recovery requires all three plus the exact predecessor checksum ZIP. This commit does not establish that the Git runtime tree is identical to those archives.

## Acceptance boundaries

- DAY-03 functional matrix: 1/12.
- DAY-04: IN_PROGRESS; new policy capture on Mac/UTM NOT_RUN.
- Authenticode verification and UEFI revocation enforcement: UNVERIFIED.
- Independent prerequisite receipts: 0/6; one-shot Lockdown Integrity experiment NOT_AUTHORIZED.
- Independent external root/counter: NOT_PROVISIONED; controlling systemd supervisor INCOMPLETE; real restart, cross-UID mediation and post-run quiescence NOT_RUN.
- IPC, audit, general scanner and production admission: BLOCKED.
- DAY-05 and Stage 71: NOT_OPENED.

No changes to firmware, kernel, bootloader, AppArmor, PID384, DynamicUser, PrivateNetwork, seccomp, NoNewPrivs, global sysctl or audit rules are authorized by this record. No security service or scanner activation is authorized. Raw laboratory evidence, configuration and credentials are not published.
