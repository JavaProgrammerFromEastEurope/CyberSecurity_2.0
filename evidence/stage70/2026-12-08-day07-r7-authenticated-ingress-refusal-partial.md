# Stage70 R17 DAY07 R7 — Authenticated ingress refusal (partial)

2026-12-08. Public checkpoint and offline archive integrity verifier only. Private original runtime, archives and raw receipts are not published. No product integration or production authorization.

## Exact lab archive intake (reverified locally)

- Stage70_R17_DAY07_R7_AUTHENTICATED_INGRESS_REFUSAL_PARTIAL.zip: 83,739,477 bytes.
- SHA-256: a49b87c81d60359e46d51176f05ec9363dcacf8458cd732253696984bdf90a87.
- Parent SHA-256: f650e133f28cb2a098553cdfe0deaf3252fe87224d5b18149513f3061c151d43.
- Outer CRC PASS, manifest 651/651, exact runtime 379/379, candidate 164/164; no duplicate ZIP paths.
- Historical source coverage: 379/405; the other 26 historical files are not claimed recovered.

## Retained release evidence (not rerun by this Git commit)

- Three quick groups 112/112 each and three component groups 27/27 each, 417 new successful component executions; cumulative 3186. Preliminary 10 PASS / 1 FAIL retained.
- 6371 public cryptographic checks in last release; 6336 journal checks and 35 ingress checks. No independent production attestation.
- Cross-UID laboratory IPC 61071/61072 with actual peer credentials and a full 2048-entry SQLite journal; positive path used synthetic clock. Capacity refusal is a receiver statement scoped to the current ingress, not a durable proof of global nonexecution.
- Native preflight exit 4; time namespace unavailable. Full joint matrices 0/3.
- Historical approved executions 6418; historical crypto checks 21510; payload checks 2112; historical public checks 19737. Prior counts not increased by this commit.
- Historical R7 release-chain unresolved items: 36814 untrusted rows, 314 missing proofs, 2 missing binding sets. These counts are not independently reconciled against the separate Mandatory Lifecycle intake checkpoint.

## Public verifier

Run against the original private archive:
```sh
python diagnostics/stage70/r7-ingress-refusal-intake/verify_archive.py /path/to/Stage70_R17_DAY07_R7_AUTHENTICATED_INGRESS_REFUSAL_PARTIAL.zip
```

Local actual archive verification passed. Five new fixture tests passed under strict ResourceWarning and DeprecationWarning with third-party pytest plugin autoload disabled for the isolated local suite; an initial attempt was blocked by the local pytest-asyncio configuration warning. Existing repository CI configuration is unchanged. The public verifier is read-only and does not execute or extract the archive. It assumes a stable input file and does not provide same-UID mutation protection. Its integrity PASS never grants production admission.

## Gate status

R7 package progress 7/10 = 70% (each criterion 10%); not total product readiness. Production BLOCKED/NO-GO; R2 HOLD; G18 0/6; DAY08 NOT OPENED; Stage71 NOT OPENED. No exactly-once, native clock attestation, OS-MAC or hardware anti-rollback claim. Remaining three criteria: attested deadline IPC, production application commit causality, three full joint matrices.
