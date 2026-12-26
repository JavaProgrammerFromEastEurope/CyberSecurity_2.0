# Stage70 R7 — R17.32 in-flight laboratory acceptance

2026-12-12. Native matrix 12/12 accepted: six pre-commit faults with retained rollback journal and restart denied; six post-commit faults with lost response and controlled restart replay denied. 48 signatures verified, 14 identical historical ledger snapshots, 12 separate postflight audits. 54 local diagnostics retained. Darwin offline terminal JSON matches archived intake report in all 43 fields; this is reproduction, not additional functional executions.

## Artifact pins
- Release: `39d3ab992a793abbc360c459c0309603f3d7e76beb9d10ab76389aeef48abd76`
- Native Evidence: `d5560aa2801e53e7f69f966c3af50c9e15638362d43cd93e5c7660de257260fa`
- Intake: `f0d6fb29da0275209fe6f147caeee4e2830c397de71a22ca0c469d522790ca0e` (9045401 bytes, 17 manifest entries).

Documentation only. Private lab logs, keys, ledger contents, archives and transport configuration not published.

## Remaining gates
Host consumption was intentionally not performed in R17.32. Restart after host consumption, mandatory cross-domain admission, supervisor crash reclamation, global legacy fencing, independent administration and protected monotonic state remain open. Direct readback of disposable authority not independently verified. Runtime total 2691 executions / 290 method identifiers; 96 specialized scenarios separate. Criterion 7 PARTIAL (formal 0%), conditional package credit 20/60, DAY08 7/26, NT-04 0/8, G18 0/6, R2 HOLD, production BLOCKED/NO-GO, Stage71 unopened.
