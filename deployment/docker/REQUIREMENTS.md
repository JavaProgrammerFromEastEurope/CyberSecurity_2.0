# R66.5.33 Docker installer requirements

Status: development candidate; Production BLOCKED/NO-GO.

Target reported environment: Ubuntu 26.10 ARM64 UTM, Docker Engine 29.10.0, Compose 5.8.0, Buildx 0.39.1. Verify actual versions; do not reinstall working components. Require local daemon, explicit administrative consent and verified backup before changes. No stored SSH passwords or private keys.

## Mandatory requirements

- D01 Verify Engine client/server, daemon, Compose, Buildx, containerd and runc; record OS, architecture, disk and memory.
- D02 Verify package origin, supported OS, pinned base image digests, dependency locks, SHA-256 manifests and OCI descriptors/DiffIDs. No implicit downloads or unverified upgrades.
- D03 Non-root UID/GID, read-only root filesystem, no privileged mode, drop ALL capabilities, NoNewPrivileges, AppArmor and seccomp; no host namespaces, devices or Docker socket mounts.
- D04 Network disabled by default; no published ports; verify daemon API exposure and socket permissions.
- D05 Enforce and verify cgroup v2 CPU, memory, swap and PID limits; bounded tmpfs; verify namespace isolation and lifecycle cleanup.
- D06 Compose configuration validation, offline health checks, bounded execution, explicit install/update/start/stop/restart consent; preserve data and original releases.
- D07 Backup and restore with verified integrity, migration checks and rollback; never remove volumes implicitly.
- D08 Read-only doctor/status; security qualification only in authorized isolated laboratory. Record PASS/FAIL/ERROR/TIMEOUT and exit codes; produce manifest and evidence archive.
- D09 BuildKit qualification, SBOM, provenance and independent trust verification; no claim of reproducibility without actual evidence.
- D10 Three strict cumulative regressions and actual ARM64 guest qualification; retain historical failures and exact R32 archive before release.

## Historical gates (reported, not revalidated)
5070 credited executions; 18 historical Mac errors; DAY08 26.92%; NT-04 0/8; G18 0/6; PR24 0%; Stage70 OPEN; Stage71 HOLD. Production BLOCKED/NO-GO. No deployment approval.

## Delivery
Permanent CyberSecurity_Installer.command, Compose, pinned build context, documentation, tests, evidence, checksums and transport archive. Initial implementation is read-only preflight; mutating modes remain disabled until application baseline and qualification are verified.
