# Requirements Traceability — Stage 54

**Baseline:** Stage 53 / 2.33.0  
**Documentation release:** Stage 54 / 2.34.0

This matrix separates implemented source functionality from partial coverage and from capabilities that are not demonstrated by the Stage 53 source tree. “Implemented” means a code path and related tests/docs exist in the archive; it does not mean production acceptance has been completed.

## Status definitions

- **Implemented** — corresponding code path is present in the source baseline.
- **Partial** — a limited implementation exists, but the broader product requirement is not met.
- **Missing** — no implementation was established in the reviewed source tree.
- **Not externally verified** — repository configuration or code exists, but external execution/deployment evidence is absent.

## Traceability matrix

| Requirement / capability | Status | Evidence in Stage 53 | Remaining work / acceptance condition |
|---|---|---|---|
| Register assessment targets and record authorization acknowledgement | Implemented | Target, scope and runner modules; target/runner/scope tests | Validate authorization workflow and auditability in a controlled customer-like process |
| Shared scanner adapter contract and registry | Implemented | `scanners.py`, `models.py`, runner tests | Define adapter compatibility/version policy |
| Offline demo scanner | Implemented | Demo adapter and runner tests | Keep explicitly labeled as demo; never present as real scan evidence |
| OWASP ZAP integration | Partial | Passive-only adapter and tests | Add separately gated profiles only after authorization model and scope controls are explicit |
| Nuclei integration | Implemented | Constrained subprocess adapter and tests | Validate pinned binary/template versions and operational behavior in an authorized lab |
| sqlmap confirmation | Missing | No executable adapter established in default registry | Implement bounded, finding-driven confirmation with strict scope and safe defaults |
| Durable asynchronous scanner jobs | Missing | Job runner executes synchronously; API queued metadata is not execution | Dedicated durable scan queue, worker leases, retries, cancellation and crash recovery |
| Notification delivery queue/worker | Implemented | Delivery queue, notification worker, retry/quarantine tests | Keep separate from scanner-job execution |
| SQLite persistence | Implemented | `db.py`, repository and repository tests | Document backup, migration and concurrency limits |
| PostgreSQL / Redis production backend | Missing | No configured backend established | Add only if validated concurrency/scale requirements justify them |
| Finding normalization and first-pass deduplication | Partial | Fingerprint-based identity and merge behavior; repository tests | Stable taxonomy and explainable cross-tool semantic correlation |
| Raw scanner artifact retention and provenance | Implemented | `artifacts.py`, provenance fields and artifact tests | Define retention, access control, encryption and customer export policy |
| Risk scoring and analytics | Implemented | Risk/analytics/contextual-risk modules and tests | Validate scoring calibration with representative authorized findings |
| Remediation tracking and SLA workflow | Implemented | Repository/API/dashboard workflows and stage tests | Customer workflow acceptance, permissions and operational metrics |
| Risk intelligence and policy governance | Implemented | Risk rules, versioning, approval, exceptions and evidence modules/tests | Validate governance model with real operator roles and audit requirements |
| HTML technical and executive reports | Implemented | `reports.py`, report tests and README | Validate report completeness and customer acceptance |
| PDF reports | Missing | No PDF generation pipeline established | Add accessible, reproducible PDF output and content-equivalence tests |
| API and local dashboard | Partial | API, typed client, dashboard and hardening tests | Clarify identity, roles, session lifecycle, tenant isolation and deployment boundary |
| Full multi-user identity / RBAC / tenant isolation | Missing | Not established by current source baseline | Threat model and explicit authorization model before exposing beyond trusted local use |
| Portable evidence bundles and cryptographic verification | Implemented | Evidence bundle, custody, Ed25519, trust registry and offline verification modules/tests | Operational key custody, rotation, trust-anchor distribution and independent retention |
| Stage 53 revalidation history | Implemented | `revalidation_history.py`, CLI and Stage 53 tests/docs | Add process-safe concurrent append protection and external checkpoint strategy |
| Docker application image / Compose files | Partial | `Dockerfile`, `compose.yaml` | Verify complete scanner-enabled topology, secrets, volumes, health checks and isolation |
| CI workflow definition | Implemented | `.github/workflows/ci.yml` | External CI run status is not externally verified in this archive |
| Python 3.11/3.12/3.13 CI execution | Not externally verified | Workflow declares a version matrix | Capture successful CI run artifacts/logs for each supported version |
| Authorized end-to-end scanner validation | Not externally verified | Unit tests and adapter code only | Run against a disposable, explicitly authorized lab and retain bounded evidence |
| Customer-ready release acceptance | Missing | No acceptance evidence in archive | Complete P0/P1 work, deployment/security review and customer acceptance checklist |

## Product acceptance gates

A release must not be called customer-ready until all of the following are evidenced:

1. Scanner jobs execute asynchronously with durable state, safe retries, cancellation and crash recovery.
2. Every active scanner action is explicitly authorized and constrained to registered target scope.
3. Scanner outputs retain source evidence and have explainable normalization/correlation.
4. Reports expose scope, methodology, limitations, severity rationale, evidence and remediation guidance.
5. Identity, access control, tenant boundaries and secrets handling are explicitly threat-modeled and tested for the intended deployment.
6. A scanner-enabled isolated deployment passes build, startup, health, recovery and authorized lab tests.
7. CI and supported Python-version results are available as run evidence.
8. Documentation, release artifacts and rollback/backup procedures are complete.

## Priority

- **P0 — execution correctness and safety:** durable scanner queue/workers; bounded sqlmap confirmation; explicit ZAP scan profiles/authorization gates; explainable cross-tool correlation.
- **P1 — customer deliverables and access model:** PDF report; portable client package; identity/RBAC/tenant model.
- **P2 — deployment and scale:** scanner isolation/Compose topology; database concurrency/scale assessment; gated lab and performance suites.


## Stage 55 update

| Requirement | Stage 55 status | Notes |
|---|---|---|
| Durable scanner job queue/claim | Partial → Implemented for SQLite claims | Atomic `BEGIN IMMEDIATE` claim and unique active lease ownership are implemented. |
| Dedicated scanner worker | Implemented | `cybersec scanner-worker` is separate from notification workers. |
| Lease renewal and stale recovery | Implemented | Heartbeat renews leases; expired jobs are reclaimable. |
| Bounded retry attempts | Implemented | Attempt count and configured maximum are persisted. |
| Running-job cancellation | Partial | Cancellation request is persisted; universal immediate process interruption is not supported by the synchronous adapter contract. |
| Exactly-once scanner execution | Missing / not guaranteed | A crash after external scanner side effects can cause a retry. |


## Stage 63 update

| Requirement | Stage 63 status | Remaining gap |
|---|---|---|
| Worker cancellation propagates into subprocess | Implemented for local POSIX supervised child-process adapters | ZAP HTTP calls and untrusted/custom adapters need separate cooperative controls |
| SIGTERM/SIGKILL cleanup on timeout and cancellation | Implemented for POSIX process groups, fixture-tested | Not a cgroup/systemd process-tree guarantee |
| SQLite `ResourceWarning` / `DeprecationWarning` closure | Full strict Python regression performed; explicit SQLite connection-close regression tests added | Prior host's timeout not reproduced, no unsupported root cause claimed |
| External job fail-closed recovery | Expired lease and interrupted external work cannot automatically retry | External process stop and operator identity not independently verified |
| Ubuntu Server and production readiness | BLOCKED / NO-GO | Gated Ubuntu integration, OS-MAC confinement, service manager, cross-UID and authorized scanner lab tests |

## Stage 64 / v2.44.0 update

| Requirement | Current evidence | Residual gap |
|---|---|---|
| Ubuntu 26.10 Python/OpenSSL/runtime compatibility | Read-only checks in `stage64_runtime.py` and safe fixtures | Actual Ubuntu 26.10 Python 3.14/OpenSSL 4 execution untested |
| systemd/cgroup independent lifecycle | `deployment/stage64/*.candidate`, kill-mode contract | Not installed/running; no cross-UID, double-fork or restart kernel evidence |
| Production admission | `production_admission.py` blocks built-in direct/worker paths | OS MAC legacy same-UID bypass, signed independent per-attempt permission absent |
| PID reuse and cgroup observations | `process_identity.py` and tests | Does not replace pidfd or atomic kernel kill authority |
| Legacy compatibility | No changed DB schema, API endpoints, PDF export signatures | Full strict regressions run separately, not Ubuntu validation |
| TЗ Controller/Workers/Reporter | Existing code retained | Real scanner workflow/correlation production acceptance in Stages 67–70 |
| Client readiness | BLOCKED / NO-GO | Complete Ubuntu host tests and independent negative MAC audit |


## Stage 65 / v2.45.0 — new isolation and durable witness traceability

See [`STAGE_65_OS_ISOLATION_RECOVERY.md`](STAGE_65_OS_ISOLATION_RECOVERY.md)
for the S65-REQ-01..08 evidence and acceptance matrix. The permit verifier,
SQLite witness CAS/recovery, kernel pre-exec implementation and opt-in tests
are **implemented**. Production OS-enforced MAC/LSM isolation, same-UID legacy
blocking, independent monotonic anti-rollback root, multi-service systemd
restart and real Ubuntu Server 26.10 acceptance remain **NOT VERIFIED / NO-GO**.


## Stage 70 / R17 DAY07 EXTERNAL ROOT R7 — Comprehensive DAY08 closure review

Development checkpoint, 2026-12-05 UTC. The historical matrix above is retained. The following acceptance criteria are a current review supplement, not a claim that all earlier product modules were re-tested. Published-tree CI and cumulative private LAB evidence are separate.

### Measurable customer-ready product gates

| Gate | Required evidence | Current review |
|---|---|---|
| Durable scanner jobs | Complete registered worker lifecycle matrix, bounded cancellation/retries, restart/recovery and verified process cleanup; no silent re-execution | OPEN |
| Authorization and scope | Every active adapter and alternate entrypoint independently enforces registered scope and one-shot authorization; all denial cases verified | OPEN |
| Evidence and correlation | All supported outputs retain raw provenance, deterministic finding identity and cross-tool correlation with authorized real LAB evidence | OPEN |
| Customer reports | HTML/PDF/API reports cover scope, limitations, severity, evidence and remediation; complete customer workflow acceptance | OPEN |
| Identity/RBAC/tenant | All required role/tenant/secret matrix cases, cross-domain negatives and independently enforced custody | OPEN |
| Isolated deployment | Supported host build, health, authorized end-to-end scanners, backup/restore, service lifecycle and OS MAC evidence | OPEN |
| CI and supported Python | All four published-tree Python jobs pass with warnings fatal; separately require full private R7 matrix | Published-tree CI 156 4/4 SUCCESS |
| Release, backup, rollback | Complete exact source/evidence, reproducible release, documented backup/restore and independent rollback resistance | OPEN |

### DAY08 requirement review

| ID | Requirement | Formal credit | Measurable closure criterion |
|---:|---|---:|---|
| 1 | Protected Head R2 Linux | 100% CLOSED | Preserve accepted three-run baseline, exact source and evidence pins |
| 2 | Protected Head R2 Darwin | 100% CLOSED | Preserve accepted native historical baseline, verified source/run binding |
| 3 | ZIP integrity | 100% CLOSED | All mandatory archive SHA-256, CRC and manifests verify |
| 4 | R7 ANCHOR source manifest | 100% CLOSED | Preserve original pinned source and complete manifest |
| 5 | R7 ANCHOR cumulative Linux | 100% CLOSED | Preserve 1470/1470 historical PASS and exact evidence |
| 6 | Imported Darwin evidence integrity | 100% CLOSED | Imported nested containers and bindings verify |
| 7 | External Root software | 0% PARTIAL | All supported paths pass full strict matrices, authorization and recovery |
| 8 | Current full Darwin regressions | 0% OPEN | Three complete native 403-execution cycles, exact IDs, no skips/errors/timeouts |
| 9 | Cryptographic request authorization | 0% PARTIAL | All negative signature, identity, nonce, role, clock, replay and scope cases; independent trust |
| 10 | Independent key custody | 0% PARTIAL | Commissioned separate key domains and real independent boundary denial proof |
| 11 | Durable permit authority | 0% PARTIAL | Protected monotonic nonce consumption across commit/restart/crash and rollback |
| 12 | Atomic Anchor CAS | 0% PARTIAL | Independent protected CAS with concurrency, crash and rollback verification |
| 13 | Crash-consistent reconciliation | 0% PARTIAL | Full end-to-end ledger/anchor/journal recovery; no stale permit revival |
| 14 | SQLite compatibility | 0% OPEN | Supported native SQLite runtime, product integration and migration/rollback tests |
| 15 | Darwin SIGKILL recovery | 0% OPEN | Every required native phase and pre/postcommit receipt verified |
| 16 | IPC READY stability | 0% OPEN | Full bound READY/signature receipts, no missing READY or receive timeout |
| 17 | Verified process cleanup | 0% PARTIAL | All owned processes and descendants verified exited/reaped; no sticky unknown topology or OS containment gap |
| 18 | Full rollback resistance | 0% OPEN | Independent witness rejects complete application/ledger/anchor rollback to genesis |
| 19 | Independent hardware root | 0% OPEN | Commissioned hardware root, independently trusted EK/AK, challenge quote and monotonic floor |
| 20 | Trusted clock | 0% OPEN | Independent trusted clock/domain with reboot/reset/rollback negatives |
| 21 | Mandatory production IPC | 0% OPEN | All production entrypoints require IPC; all direct and legacy bypasses denied |
| 22 | OS-enforced legacy fencing | 0% OPEN | Live same-UID MAC/LSM enforcement, restart and alternate-entrypoint negatives |
| 23 | Live systemd/AppArmor | 0% OPEN | Actual supported host kernel and independent service-manager lifecycle evidence |
| 24 | G18 prerequisites | 0% OPEN | Six independent prerequisites, with separate R2 hold release criteria |
| 25 | Exact historical pinned dependencies | 0% OPEN | All original bytes available and SHA/size/CRC matched; exact original R2 containers |
| 26 | Darwin run/source binding | 0% PARTIAL | Three native matrices with complete reports and exact run/source identity |

Formal closure: **6/26 = 23.08%**; partial 8/26 and open 12/26 are not admitted. Inherited expert readiness 45% is not a measured completion percentage. G18 0/6; R2 hold ACTIVE. No DAY08 or Stage71 opening.

### Candidate review and exact release pins

Six changed runtime files harden Exit/Reap type checking, fresh query sequence and duplicate-reap rejection, and strict IPC JSON frame parsing (duplicate keys and nonfinite constants rejected). Seven negative test cases added. Deadline budgets unchanged; global coverage remains diagnostic-only, sticky errors preserved. Read-only Linux code-fixture mode is explicit LAB-only, never production MAC proof. Directories 0755, Python files 0444, other files 0600; Python import and code-write/data-read denial checked under three real UIDs. Original private and rejected 0711 fixture attempts retained.

| File | Bytes | SHA-256 |
|---|---:|---|
| Stage70_R17_DAY07_R7_DAY08_CLOSURE_CANDIDATE_SOURCE.zip | 33580 | 3b0efafe55b9ba77be4e6cf733b009482fafc43c3b775281b545304040fd8c69 |
| Stage70_R17_DAY07_R7_DAY08_CLOSURE_CANDIDATE_QA.zip | 6901125 | b95a934434f3a5b2a1d6bbe2caafc54fb0ccbeb07c9c4a115a1fe34e68fc8921 |
| Stage70_R17_DAY07_R7_DAY08_CLOSURE_CANDIDATE_CHECKSUM.zip | 7459 | 2bd453c6ad6d25c50e66e67b2216244bedf701b71e8fa2109b03991ee2617cd4 |
| Run_R7_DAY07_Closure_Mac.command | 2221 | 4fab27ff705ae428110c9fb8bce68feaa22dc7b2635f4fab08487e15fce94423 |
| Auto_Run_R7_DAY07_Closure_Mac.command | 965 | 6055fcda365b9e4ad48565541a7f561b15f891f82fac6ca3e853162c52e64bb4 |

Current source manifest SHA-256 `2c68def9193df5bcafae5b832322e0407689f7f4e20446f3227dfc53f7ce5707`, 375 entries. All 17 original input pins and 15 ZIP CRC checks reverified; layered SOURCE requires exact previous inputs. Three release ZIP CRC/manifests verified: 19/19 SOURCE, 256/256 QA, 5/5 CHECKSUM. Original DAY08 and R2 hold JSONs remain byte-preserved.

### Actual local review evidence

- Previous plan 445 Linux root LAB / 396 Darwin. New plan 452 Linux root LAB / 403 Darwin; three cross-platform cycles 2565 planned executions. Linux discovery 452/452 unique namespaced IDs, no loader errors; Darwin plan static only.
- Targeted strict runs 50/50, 50/50, 50/50 (14.302, 13.919, 14.245 seconds). Same discovered PASS IDs each run.
- Interrupted full Linux attempt: 22/44 completed suites, 215 raw PASS, 18 parent FAIL (including one parent with three failed subtests), 17 admitted suites, controller exit 4. No full matrix accepted.
- First traversable LAB recheck 19/19; rejected strict 0711 directory attempt 1/19 PASS (Python import enumeration denied); revised 0755/0444/0600 fixture 19/19, five suites exit 0 and GROUP_ESRCH. All original failures retained.
- Read-only authority observation: no TPM device exposed; independent hardware, clock, MAC and mandatory IPC unverified. Empty and forged positive authorization claims rejected. G18 0/6.
- Actual package hydration-only launcher and atomic evidence export smoke passed (exit 4 by design; no regression admission). Missing-input smoke denied and exported. Both macOS wrappers pass syntax and help; Linux negative exits 4. Positive native macOS execution pending.
- No new accepted cumulative PASS. Inherited 36,824 recovery + 28,472 historical + 5,501 imported Darwin = 70,797; 134 accepted historical regressions. Historical union coverage 61/61, physical availability 12/61 at previous registry audit, priority 7/7 and 163 historical manifest records. Exact remaining original bytes not retrieved.

Production **BLOCKED/NO-GO**. KNOWN_LAB_GAP_FULL_ROLLBACK_NOT_PREVENTED. Three full Linux and three full Darwin cycles, live independent authority and remaining historical dependencies are not completed. No UTM or SIP changes. This publication is a sanitized public review; private runtime and raw evidence remain in the exact private archives, not committed to the public repository. Existing CI configuration is unchanged; a green public CI is not R7 production acceptance.


### R7 Darwin SDK recovery checkpoint

Exact PROFILE restored (SHA256 afe52304011d05778902b2918ea4173ec9ea204f5e8933bfef97be86eba6565a, 10007801 bytes, 11/11 internal manifest). Historical physical availability 13/61, union 61/61. Native launcher routing and SDK preflight candidate integrated; native compilation and execution pending. Two prior PHASE_TIMEOUT receipts retained; traced BOOT at 2.302286666 s of original 3 s budget, no phase receipt. No deadline increase. New source manifest dc07cffaf2a5190ef9cd9e954f4382fd8170cac986967a9e65a4a2cde47cc637, 375 entries verified by hydration. Linux partial matrix 187/187 raw PASS across 18 admitted suites; interrupted controller exit 4, zero complete cycles. Discovery rerun interrupted. No TPM device, false authority claim denied. Accepted historical totals unchanged 70797 PASS / 134 regressions. DAY08 6/26, G18 0/6, R2 hold active, production BLOCKED/NO-GO. No DAY08 or Stage71 opening. Private runtime remains in private archives.

Candidate archive SHA256: SOURCE a8799abe7fd8052e2343b8d6151e1935a49d92034d6c1215a761e1451e9945a0; QA 04ce7c9ec40a492386dcc0a49f8e14ab34b395d216547267765e4dbf281b4122; CHECKSUM 42d5843264d8c42fcf69017dc72bdb3abf422c9e3b1f58d120a31a2c07c97a44.
