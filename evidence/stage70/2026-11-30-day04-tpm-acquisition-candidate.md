# Stage 70 — DAY-04 WP10–WP12: TPM Acquisition Candidate

Date: 2026-11-30. Candidate evidence checkpoint, not production acceptance.

## Verified baseline

- Canonical Path Repair macOS: 189/189 PASS, 8.992 s, exit 0.
- Retained evidence SHA-256: `92f5b5f319dbf31ebd8bc219d5ec3648118f52f231d1a748ce965b00344c8bd9`; 602185 bytes; 536 manifest checks; 604 prior ZIP entries retained unchanged.
- Two historical macOS canonical-path assertion failures retained.
- Acquisition candidate: three full local matrices of 97 + 72 + 20 tests, 567 successful test executions; all nine batch exit codes 0. No new fixtures.
- Final launcher: 189/189 PASS, external exit 0; missing historical segment exit 1. Initial RELEASE_PIN failure (variable collision) and subsequent interrupted launcher attempt retained.
- Retained earlier live SQL transition: 63 scenarios; not rerun by this candidate.

## Immutable release pins

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Stage70_DAY04_TPM_ACQUISITION_CANDIDATE_SOURCE_LT10MB.zip | 9999904 | 1819ccdeee8bd2f0d087cce5b4ec51d12c9d4ab553fabceee862359a4628b0f4 |
| Stage70_DAY04_TPM_ACQUISITION_CANDIDATE_QA_AND_EVIDENCE.zip | 9992443 | 927e2916c97bcbe96c6a68cebff4b986caacecca6c0ad4f976924ce50e8c9e58 |
| Stage70_DAY04_TPM_ACQUISITION_CANDIDATE_SHA256_CHECKSUM.zip | 5723858 | 6d06346d5b393ab9f67d4b0277990a0754ce297ac615f3cebda81f8b6b296be8 |
| Run_DAY04_TPM_ACQUISITION_Verified_Archives.command | 26651 | 38b400382aeed9c87a456ccce39cd09a86951b7fbb6fc9e004e0eda2305a6c21 |
| LAUNCHER_VERIFICATION_EVIDENCE.zip | — | 38071f7eff8a019333e12687e0312a61bc2c878065c45e9cdaf5ec37e6e0bd00 |

All three release ZIP CRC checks pass. SOURCE and QA are retained historical segments; new acquisition source, evidence and pinned history are in CHECKSUM. Mandatory external Enrollment checksum pin: `4af842f7272ebe094847ab6d5b337ee1ae777be0285574842a6734a783b4905c`. Immediate predecessor Canonical Path Repair checksum: `291ad3ac07c7231df4bde3db5a7a681b12c9c35d176c8c90f608eab6ae6f838c`. Initial failed acquisition checksum retained separately: `d6ec1d13f400f324bdfca24fc864433461cb37496c6d60f75a272783b2a8e2d0`.

## Acquisition scope

Separate Debian 13 ARM64 reference lab (AMD64 profile also available). Download-only acquisition candidate for official packages tpm2-tools, swtpm and libtss2-tcti-swtpm0t64. Explicit independent Debian archive keyring pin and manual LAB_DEBIAN_TPM_DOWNLOAD_ONLY consent required. APT configuration probe passed; local DNS lookup exit 2. Actual authenticated package download, runtime dependency closure, installation, reference tool interoperability and simulator execution remain unverified. No new VM created, no existing guest or security-control changes. Offline and simulator execution require their existing separate consent and signed review gates.

## Acceptance state

- DAY-04: IN_PROGRESS
- Latest acquisition candidate macOS regression: NOT_RUN (predecessor repair macOS PASS only)
- Offline MakeCredential: 0/3
- Simulator matrix: 0/7
- Hardware anchor: NOT_PROVISIONED
- Independent prerequisites: 0/6
- Cold Acquisition: BLOCKED_NO_EXTERNAL_STORAGE
- Epoch: TRANSITION_REVIEW_ONLY; no activation
- Production: BLOCKED/NO-GO
- DAY-05 and Stage 71: NOT_OPENED

This commit records a sanitized evidence checkpoint only; it does not import the runtime source tree or raw evidence archives, confer production admission, or imply hardware attestation. Full release and historical failures remain in the private release library.
