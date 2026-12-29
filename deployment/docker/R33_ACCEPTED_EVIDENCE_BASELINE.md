# R66.5.33 accepted qualification baseline

2026-12-14. Engineering scope only; not production certification.

| Direction | Engineering credit |
|---|---|
| Requirements and architecture | 100% planning |
| Docker Engine preparation | 100% observed inventory |
| Source integrity | 100% archive manifest, 169/169 |
| Static containerization | 100% static scope only |
| Read-only Docker diagnostics | 100% inventory scope |
| Evidence Manager | 100% engineering credit for collection, transfer and integrity; negative UTM logs not supplied |

Evidence pins (SHA-256):
- R66_5_33_DIAGNOSTIC.zip: 758944371774ffd58774f4d61f765814d1483f18e0b319c44b1d7c55db34bdec
- CyberSecurity_2.0_Evidence_Manager_UTM_Evidence.zip: 96a49b62f95dafff35fdd76af50aa1d8630a38c0ace5100aeab29c9eab21ffc9 (CRC 9/9, internal SHA 8/8)
- Evidence(3).zip: 20c0a567e526719742800bd68873af4313b67974195ace978d97817dc8c3d1f2 (historical Mac regression)

Observed Ubuntu 26.10 ARM64, Docker 29.10.0, Compose 5.8.0, Buildx 0.39.1, cgroups v2, AppArmor default, seccomp builtin. Runtime enforcement not tested.

Reuse accepted evidence without rerunning unchanged scoped tests; verify digest and applicability on import. Changes to source, platform, dependencies or policy invalidate affected claims. Hashes do not establish independent authenticity. Git tree equivalence to archive not established. SSH key path unresolved. No new test credit; historical total 6039. Preserve historical FAIL/ERROR. DAY08 26.92%, NT-04 0/8, G18 0/6, PR24 0%, Stage70 OPEN, Stage71 HOLD, Production BLOCKED/NO-GO. Final installer commit remains pending.
