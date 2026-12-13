# R66.5.12–R66.5.17 Docker qualification checkpoint

## Scope and commit policy

This commit adds the Docker qualification source, tests, release review metadata, compact QA outcome records, and a public-safe evidence hash index for R66.5.12–R66.5.17. It does not modify the Cyber Security application runtime, scanner admission policy, Docker daemon configuration, or OCI acceptance policy.

Raw release ZIPs, raw UTM Evidence ZIPs, and Mac UTM launchers are intentionally excluded. Their exact SHA-256 values and byte sizes are recorded in `evidence/docker/R66_5_12_17_ARTIFACT_SHA256SUMS.txt`. Host-specific SSH transport details are not published. Full historical QA logs and failure artifacts remain in the original local release archives.

## Verified native outcomes

| Release | Native result | Key evidence | Cumulative test executions |
|---|---|---|---:|
| R66.5.12 | Bounded Docker runtime probes passed; strict OCI gate remains failed | CPU/RAM/PID/swap limits, network-none, nonroot, read-only, seccomp, NoNewPrivs, zero capabilities; owned containers removed | 1,932 |
| R66.5.13 | Log-retention probe passed | 3,072 records emitted; 1,242 retained (sequence 1,830–3,071); clean exit and container removal | 2,062 |
| R66.5.14 | Stability probe passed | 90.003 s; 19 samples; 18 work cycles; memory growth 438,272 B; PID 1; four FDs; no throttling | 2,209 |
| R66.5.15 | Application L1 Docker probe passed | 100 synthetic records; 200 reads; p95 7.932526 ms; 120.029 s; 13 samples; SQLite integrity OK; cleanup passed | 2,374 |
| R66.5.16 | Docker Compose lifecycle passed | Compose 5.8.0; two graceful cycles; same container ID; exit 0; no remaining project containers, networks, or volumes | 2,545 |
| R66.5.17 | Local contract tests passed; native Docker healthcheck pending | 96 local test executions (32 × 3); zero native Docker runs; `native_health=PENDING` | 2,684 |

Counts above are cumulative test executions as recorded by the release review metadata, not a count of unique test cases. R66.5.17 is committed as a locally tested implementation candidate only; it is not represented as native-qualified.

## Preserved gates and limitations

- `strict_index_equal=false` remains unchanged; every native review remains `*_STRICT_INDEX_FAIL`.
- `ADR_OCI_002=CANDIDATE_NOT_APPROVED`; no signature, trusted builder, or independent provenance root is claimed.
- PR24 remains 0%; Stage71 remains HOLD; Production remains BLOCKED/NO-GO.
- Live Restore, full production readiness, and long-duration multi-day stability are not established.
- No Docker daemon settings were changed; no image pulls or new builds are claimed in these native evidence runs.
- Final local unit-test cycles exited 0. Separate strict review commands exited 2 because the strict OCI/index gate remains closed; those outcomes are preserved, not reclassified.

## Integrity

All six release ZIPs, all five native Evidence ZIPs, and all five transport Evidence ZIPs passed their sidecar SHA-256 checks and ZIP CRC checks at commit preparation. R66.5.17 has no native Evidence yet. Source snapshots, test modules, README/REVIEW metadata, criteria, and QA status records are committed under `qualification/docker/`.

## Next gate

Run R66.5.17 UTM healthcheck qualification and attach native Evidence SHA-256 before crediting the unhealthy-to-healthy transition. Do not relax the OCI gate to obtain a PASS.
