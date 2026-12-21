# Cyber Security 2.0 — Stage 70 V75 R21

**Mandatory AJAX Spider & Human-Only Remote Admission, read-only corroboration**

Status: `Stage 70 BLOCKED/NO-GO`, `Production BLOCKED/NO-GO`, `DAY-04 NOT_RUN`, `Stage 71 NOT_OPENED`. New Ubuntu R21 E2E: **NOT_RUN**. This release adds no new functional Stage.

## Provenance / exact cumulative lineage

`r20_exact.zip` is a **byte-exact copy** of `Stage70_V75_TTY_Quiescence_R20_LT10MB.zip`. It contains exact `r19_exact.zip` and, through the cumulative chain, original R9–R18. `R20_QA_AND_EVIDENCE_IMMUTABLE.zip` is the exact prior QA/evidence archive, including historical unsuccessful tests. `EVIDENCE(20261128-095408).zip` is byte-exact and append-only compared to embedded `EVIDENCE(20261128-093610).zip` (227 preserved regular files and 78 additions). `Stage70_V75_Remote_Manual_AJAX_Audit_20261128.md` and `.json` are pinned unchanged. The two read-only R9/R10 upstream reference sources in QA are **for inspection, never executed or substituted for the inherited runner**.

## Mandatory AJAX contract

The **unaltered original** R20→R19→R10 VM code is the only authority for remote execution. The original R10 positive-control gate requires successful ZAP API readiness, `Spider = PASS_100_PERCENT`, first Passive drain, Firefox Headless/WebDriver, `AJAX = PASS_COMPLETED_FIREFOX_HEADLESS`, nonzero `ajax_in_scope_result_count`, and `Passive = PASS_DRAINED_AFTER_SPIDER_AND_AJAX`. R9 resolves each AJAX message ID through `core.view.message` with explicit internal URL scope; B=384 additionally needs zero PID denials, seccomp=2 and NoNewPrivs=1. The original aggregate paired diagnostic **always** returns blocked/observation-only, even for complete six-trial evidence. It does not open production.

R21 adds a **separate stricter offline checker** `r21_ajax_contract.py`, with `--mode verify-trial`, that requires typed HTTP-message proof data for each ID (same ID, complete HTTP request line, internal URL, no duplicate IDs/URLs), trace of AJAX completion and second Passive **after** the message operations, verified WebDriver session and fixture navigation, exact PID limit and sandbox attestation. It refuses to independently treat an earlier R9 `resolved=3` counter as captured URL evidence. **Synthetic or user-supplied JSON that passes these structural checks is NOT authenticated remote evidence and never grants `LAB_PASS`, production admission or the 24-cell gate**. No actual historical URL headers are manufactured. Source trust must be established separately from original signed/pinned evidence.

An early prerequisite failure is a **legitimate STOP**: mark `AJAX NOT_RUN` and trial `BLOCKED`, never force AJAX after a fail-closed STOP or convert `NOT_RUN` into PASS. No Active Scan. Only the exact authorized `http://day03-target:8080/` Docker lab target may be used. The existing original scan source and Compose fields are unchanged. Stage 70 remains NO-GO.

## Manual operator and remote safety

All prompts must be typed **by a human** in the real Mac terminal: `READONLY`, `APPLY`, `256`, `384`, `LAB`, `SNAPSHOT`, `YES`. **No automatic YES, defaults or environment bypass.** R21 makes no SSH or browser calls itself. The remote modes restore pinned R20 in a temporary directory and execute it directly with operator stdin/stdout/stderr, no shell. The inherited R20/R19 `remote-audit` requires fresh point-in-time quiescence. Missing R8 source evidence results in `R9_R8_EVIDENCE_REQUIRED_FOR_REMOTE` and STOP. `Ctrl+C` (130) leaves remote quiescence UNVERIFIED; local process reaping is not remote proof. PID A=256, B=384, 3 repetitions per arm, 4 roles per repetition: **24 cells required**; unknown/missing evidence is NEVER imputed.

Historical evidence included two B=384 internal lab positive controls with **3 in-scope URLs each, zero PID denials and second Passive PASS**. New EVIDENCE from 09:54 UTC contains only local reviews, **new Ubuntu A/B NOT_RUN**, **fresh remote quiescence UNVERIFIED**, real macOS YES **NOT_VERIFIED**. Prior 180-second ZAP API timeout (18 URLError, 0 PID denials), exit130, and R8 prerequisite remain unresolved. PID/AJAX causality is NOT_PROVEN.

## macOS: download all 3 ZIP files into ~/Downloads

```bash
cd "$HOME/Downloads"
BASE="Stage70_V75_Mandatory_AJAX_R21_LT10MB"
QA="Stage70_V75_Mandatory_AJAX_R21_QA_AND_EVIDENCE"
unzip -oq "${BASE}_SHA256_CHECKSUM.zip"
shasum -a 256 -c "${BASE}.zip.sha256"
shasum -a 256 -c "${QA}.zip.sha256"
unzip -oq "${BASE}.zip"
unzip -oq "${QA}.zip"
cd "$BASE"
bash Run_Stage70_V75_AJAX_R21.command --mode integrity
bash Run_Stage70_V75_AJAX_R21.command --mode audit
bash Run_Stage70_V75_AJAX_R21.command --mode review
```

Only for a personally authorized, isolated lab with snapshot and no parallel launch, using a **real TTY**, verify a fresh remote quiescence:

```bash
bash Run_Stage70_V75_AJAX_R21.command --mode remote-audit
```

Type `READONLY` yourself. If the result is BLOCKED or `R9_R8_EVIDENCE_REQUIRED_FOR_REMOTE`, do not proceed. Only after a successful **new** quiescence audit:

```bash
bash Run_Stage70_V75_AJAX_R21.command --mode paired-diagnostic
```

This mode repeats a fresh remote audit, then requires all original explicit operator inputs. The AJAX/second-passive verification runs only after successful prerequisite admission; R10 still refuses aggregate production acceptance.

Optional offline structural validation of an explicitly supplied evidence fixture (NO scan, NO lab-admission proof):

```bash
bash Run_Stage70_V75_AJAX_R21.command --mode verify-trial \
  --trial-json /path/to/ZAP_FOCUSED_STATUS.json \
  --messages-json /path/to/recorded-readonly-core-messages.json \
  --arm B --replicate 1
```

The `messages-json` file, if it exists, holds sensitive HTTP request headers; store it locally and securely. Do not upload secrets or unredacted authorization headers. Never synthesize records just to get a green result. Historical release may not contain this raw proof — absence is correctly `BLOCKED` for R21 independent verification, regardless of earlier inherited R10 LAB_PASS observations.

## QA and limits

Three independent local strict regressions (ResourceWarning and DeprecationWarning as errors), full R12–R21 suites, CRC/SHA-256 of all ZIPs, tested `integrity`, `audit` and `review` after clean extraction. Includes stdout/stderr/exit codes/durations/SHA manifest and retained negative tests. No new Ubuntu E2E in this environment; never infer production readiness from local PASS. Each of three downloadable ZIP files must remain strictly below 10,000,000 bytes. GitHub unchanged.
