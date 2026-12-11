# Gate11 Raw Evidence and Vendor Chain Recovery R3

Production BLOCKED/NO-GO; Gate11 0/1; DAY-04 OPEN; DAY-05 NOT_OPENED. R3 does not install packages, change AppArmor, execute a container or commission trust. This release adds byte-exact raw-archive transport and an offline controller around the unchanged R2 launcher. The original 49,213,285-byte archive was not accessible to the development environment; its two real-input tests remain errors until the exact bytes are supplied. No skip, mock substitution or test waiver.

## Transport original from your Mac

The only acceptable archive is `Archive(20261201-130107).zip`, SHA256 `165f8040583d06dd0a6b7fa2ebc1128eafdfb9a0b4ddd1469448cb3e7a65a690`. Run the separately distributed `raw_recovery.py` under Python 3. Verify first; split only after exact size, SHA-256 and ZIP CRC pass. The destination directory must not exist, and its parent must exist and must not be a symlink.

```bash
python3 "$HOME/Downloads/raw_recovery.py" verify "$HOME/Downloads/Archive(20261201-130107).zip"
python3 "$HOME/Downloads/raw_recovery.py" split "$HOME/Downloads/Archive(20261201-130107).zip" "$HOME/Downloads/DAY04_RAW_TRANSPORT"
```

Send all seven RAW_ORIGINAL_PART_*.zip, RAW_TRANSPORT_INDEX.json, and the separately printed index_sha256. Preserve original; no recompression/reconstruction from package files. These are private evidence, never upload to public GitHub. Receiver may `join <parts-dir> <new-archive-path> --index-sha256 <printed pin>`. Each part is a ZIP_STORED exact byte range; final fixed original pin is mandatory even if index and part hashes are mutually consistent. Synthetic tests validate mechanics only.

## Run R3

Place three R3 archives and `Run_DAY04_GATE11_RAW_RECOVERY_R3.command` in Downloads. The launcher checks all three exact pins and the new checksum manifest. It never trusts a candidate key as independently approved. `--audit-only` rechecks the R2 Event and runs new local transport tests. Exit 4 is intentional NO-GO. `--regression` adds unchanged R2 local suites and requires six external pinned history ZIPs (same as R2). `--full-offline` requires explicit original or seven parts plus index pin and delegates unchanged R2 offline audit and tests. No online or privileged mode is accepted by R3; existing R2 authorized manual workflows are preserved in exact R2 launcher and documentation, not auto-invoked. No approval is implied by a valid archive, successful test, or GnuPG fingerprint.

```bash
bash "$HOME/Downloads/Run_DAY04_GATE11_RAW_RECOVERY_R3.command" --audit-only
bash "$HOME/Downloads/Run_DAY04_GATE11_RAW_RECOVERY_R3.command" --regression
bash "$HOME/Downloads/Run_DAY04_GATE11_RAW_RECOVERY_R3.command" --full-offline --raw-intake-archive "$HOME/Downloads/Archive(20261201-130107).zip"
```

Use `--archive-dir` for alternate non-symlink archive directory and `--out` for an alternate local evidence directory. `--raw-parts` requires `--raw-index-sha256`. Inherited evidence is saved in R3 receipt directory and isolated R2 Events directory inside the R3 receipt directory; copy exact logs and Events. Do not equate transport verification with signed raw-chain verification. Existing full-offline mode remains fail-closed. Independent vendor policy/revocation, exact signed containerd.io metadata and DEB, loaded AppArmor attestation, authenticated OCI dependency closure, independent freshness and protected checkpoint remain unestablished. Historical releases omit signed Valid-Until; independent witness required. No same-UID attacker protection claimed for local staging.

## Packaging

SOURCE and QA retain exact R2 bytes. R3 checksum preserves R2 checksum and launcher, R3 sources and private QA index. Complete new and previous raw receipts are separately pinned; keep all files. Never publish private evidence in GitHub. Git HEAD baseline: 28ab4e72f0623794fbf7feb08ab440064790aab8.
