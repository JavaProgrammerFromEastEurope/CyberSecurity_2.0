# Docker qualification source snapshots — R66.5.12–R66.5.17

The two source-only archives contain release-specific Python audit/probe/contract/test code, per-release QA status summaries and pinned dependency identity metadata. The R66.5.12–R66.5.14 archive also contains the shared criteria TSV files.

Extract both from the repository root:

```bash
tar -xzf qualification/docker/R66_5_12_14_SOURCE_SNAPSHOT.tar.gz -C qualification/docker
tar -xzf qualification/docker/R66_5_15_17_SOURCE_SNAPSHOT.tar.gz -C qualification/docker
```

Raw release ZIPs, UTM Evidence, SSH launchers, private host details, README/review duplicates and Python bytecode are excluded. Exact artifact hashes are in `evidence/docker/R66_5_12_17_ARTIFACT_SHA256SUMS.txt`. R66.5.17 is locally tested only; native Docker healthcheck qualification remains pending. Strict OCI acceptance and Production BLOCKED/NO-GO remain unchanged.
