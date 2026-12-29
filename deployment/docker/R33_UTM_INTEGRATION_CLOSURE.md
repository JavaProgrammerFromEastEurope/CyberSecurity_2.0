# R66.5.33 MacBook / Ubuntu UTM integration closure

2026-12-14. Accepted engineering scope: current laboratory session, 100%. Prior baseline commit e6f5364e5442ca80a02690603edf9de569849151.

Parent evidence ZIP SHA-256: 1f3199c2bc16c79d1dd3b663ee67be5c7e2aefe2aa9d26c71150aaa4b259a5e7 (manifest 13/13, CRC PASS).
Recovery ZIP SHA-256: 61222a11046fa9f4f80138d222750e9dcbe9f6d8700b86042f73490c834d544c (manifest 4/4, CRC PASS).

User terminal transcript reports reachability, SSH port, dedicated Ed25519 key, bidirectional SCP and matching round-trip bytes. Initial batch SSH runs returned 255/255/255. After loading key into agent, three independent strict-host-checking batch sessions returned 0/0/0; recovery archive contains those results. Preserve historical failures. Original failed-run ZIP not supplied; transcript is retained locally. No post-reboot persistence or independent host-key provenance demonstrated. No new regression executions or duplicate credit. Historical total 6039; three SSH recovery checks separately recorded. Reuse unchanged scoped evidence after digest and applicability verification. No deployment or runtime enforcement proven. Engineering roadmap 7/13 = 53.85%; final installer commit pending. DAY08 26.92%, NT-04 0/8, G18 0/6, PR24 0%, Stage70 OPEN, Stage71 HOLD, Production BLOCKED/NO-GO.
