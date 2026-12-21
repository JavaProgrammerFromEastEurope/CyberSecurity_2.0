# Cyber Security 2.0 Stage 70 V75 R13 — Mac + UTM Ubuntu ARM64

Поместите три ZIP в ~/Downloads. Сначала SHA-256, затем полная распаковка QA до integrity.

```bash
cd "$HOME/Downloads"

BASE="Stage70_V75_Firefox_PID_Independent_R13_R9_CrossCheck_LT10MB"

unzip -oq "${BASE}_SHA256_CHECKSUM.zip"
shasum -a 256 -c "${BASE}.zip.sha256"
shasum -a 256 -c \
  Stage70_V75_Firefox_PID_Independent_R13_R9_CrossCheck_QA_AND_EVIDENCE.zip.sha256

unzip -oq "${BASE}.zip"
unzip -oq Stage70_V75_Firefox_PID_Independent_R13_R9_CrossCheck_QA_AND_EVIDENCE.zip

cd "$BASE"

bash Run_Stage70_V75_Firefox_PID_R13.command --mode integrity
bash Run_Stage70_V75_Firefox_PID_R13.command --mode audit
bash Run_Stage70_V75_Firefox_PID_R13.command --mode review
```

Перед повторным экспериментом:

```bash
bash Run_Stage70_V75_Firefox_PID_R13.command --mode remote-audit
```

Только при подтверждённой удалённой quiescence, наличии snapshot, разрешении на внутреннюю лабораторию и отсутствии параллельного запуска:

```bash
bash Run_Stage70_V75_Firefox_PID_R13.command --mode paired-diagnostic
```

Операторские подтверждения READONLY, APPLY, 256, 384, LAB, SNAPSHOT, YES сохраняются через R12 → R11 → R10; бюджеты A=256, B=384. Fail-closed. Sandbox, seccomp, NoNewPrivs, scope и Active Scan без изменений. Stage70 BLOCKED/NO-GO. DAY-04 NOT_RUN, Stage71 NOT_OPENED.

R9 historical evidence supplied within QA ZIP and independently checked during audit. Successful R9 Ubuntu E2E is NOT claimed.
