# Cyber Security 2.0 — repository instructions

## Required reading before WP work

Before planning or modifying a WP, read:

1. [Roadmap I001–I540, January–March 2027](docs/roadmap/CyberSecurity_2.0_Roadmap_540_RU.md).
2. [Iteration register (540 rows)](docs/roadmap/CyberSecurity_2.0_Roadmap_540_Iterations.tsv). Identify the applicable iteration(s), expected outcomes and dependencies.
3. The most recent relevant WP handoff in `docs/` and approved requirements/RTM. For WP01, start with the [R222.1 handoff](docs/WP01_R222_1_HANDOFF.md) and its I007 matrix; always check for newer evidence and commits.

The roadmap is a planning budget, not evidence of completion or an authoritative replacement for the original 233-row RTM. WP02–WP17 allocations are provisional until reconciled with the original requirements. Do not mark an iteration PASS merely because its date has passed. Keep the plan distinct from actual status.

For each iteration: pin the exact candidate and expected contract, preserve historical PASS/FAIL/ERROR/TIMEOUT and original SHA-256 references, validate relevant changes without repeating unchanged accepted evidence, and report actual acceptance, remaining gaps, and the next iteration. Use three targeted strict regressions and authorized Native ARM64 evidence when needed. Preserve the user-approved lab constraints: no external scanner/delivery, no AWS or policy relaxations. Do not open WP02 or dependent packages before their required gates; Production NO-GO and Stage71 HOLD until independently authorized. Source integration only after the applicable Gate; no force push. A documentation handoff does not authorize or change product execution.
