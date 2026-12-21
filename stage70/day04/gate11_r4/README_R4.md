# Cyber Security 2.0 — Stage70 DAY-04 R4: new evidence acquisition after historical loss

Production BLOCKED/NO-GO. DAY-05 NOT_OPENED. No installation, runtime dispatch, policy mutation or guest access without manual consent. The historical file Archive(20261201-130107).zip (49,213,285 bytes, SHA-256 165f8040583d06dd0a6b7fa2ebc1128eafdfb9a0b4ddd1469448cb3e7a65a690) is unavailable as reported by the operator. New bytes are not that original. Historical RealIntake and OCI plan test errors are retained; do not modify their tests or use new data as historical input.

## Run (Python 3, no automatic dependency installation)

Download R4 SOURCE ZIP and the external `.command` into the same directory on macOS and the authorized Ubuntu UTM guest. Verify the SHA256 from the release ledger before running. The launcher checks source ZIP pin and manifest before extracting known files into a temporary directory. On Mac:

```
bash Run_DAY04_GATE11_REACQUIRE_R4.command challenge
```

Save the resulting 64-character nonce; copy both files to the guest using your existing trusted UTM shared folder. In the Ubuntu terminal, using a local filesystem directory rather than the shared folder for output:

```
bash Run_DAY04_GATE11_REACQUIRE_R4.command collect --nonce NONCE --out "$HOME/DAY04_R4_NEW_RAW"
```

Enter the displayed manual READONLY, LAB, SNAPSHOT, YES and scope tokens only for an authorized snapshot lab. Run initially without sudo; unreadable AppArmor is explicitly recorded. No automatic SSH connection or sudo. Copy the completed NEW_RAW_INDEX.json and every NEW_RAW_PART_*.zip to Mac privately. Record index_sha256 from terminal through a separate authenticated path. On Mac:

```
bash Run_DAY04_GATE11_REACQUIRE_R4.command review --parts "$HOME/Downloads/DAY04_R4_NEW_RAW" --index-sha256 INDEX_SHA --nonce NONCE --out "$HOME/Downloads/R4_REVIEW.json"
```

Exit 4 means admission remains blocked, even for completed candidate collection. Inspect stdout/JSON; if no index was produced, capture failed. Preserve failure output. Output directories and reports must not already exist. Raw reports include potentially private system information: never upload to public GitHub.

Optional download-only vendor acquisition (on Mac with existing gpgv, or authorized Ubuntu). Set suite/architecture/version to the exact installed containerd.io record from the captured status. This route uses a retained public Docker keyring candidate, SHA-256 a09e26b72228e330d55bf134b8eaca57365ef44bf70b8e27c5f55ea87a8b05e2, not an independently approved trust root. No automatic installation. Network restricted to HTTPS Docker Ubuntu repository with no redirects; signed InRelease and exact Packages.gz pin verified before fetching exact package bytes. Store returned vendor transport separately.

```
bash Run_DAY04_GATE11_REACQUIRE_R4.command vendor-acquire --parts "$HOME/Downloads/DAY04_R4_NEW_RAW" --index-sha256 INDEX_SHA --nonce NONCE --suite ACTUAL_SUITE --arch arm64 --version ACTUAL_INSTALLED_VERSION --out "$HOME/Downloads/DAY04_R4_VENDOR_RAW"
```

If exact installed version not in current index, missing valid signature, missing gpgv, unavailable network, or changed baseline: BLOCKED. Offline `vendor-review` accepts independently supplied raw InRelease, Packages.gz, DEB and SHA-pinned keyring for review, not commissioning. See `--help`.

## Boundaries

Fresh observations are limited to installed dpkg status, boot identity, OS release, observed securityfs policy listing, profile files and runc binary, and matching cached InRelease files. No proof of runtime enforcement, freshness, full OCI dependency closure, Ubuntu signed package set or protected monotonic checkpoint. Local test fixture signatures are not real Docker evidence. Local epoch and nonce are integrity/correlation data, not independent freshness or guest attestation. External R3 archives remain pinned dependencies for historical reruns and are not overwritten. Original R3 source/QA/checksum retained separately due to 10 MB cap. No original archive required for new collect/review.
