# R7 root scope and deadline recovery — I/O review checkpoint

LAB-only isolated I/O candidates. Immutable pinned input bytes, CRC, full SHA-256, source readback and manifest readback are required. No gate change or native runtime integration. Fourteen standalone tests passed under strict Linux warnings. Full cumulative regressions and Darwin validation remain unavailable. Local warm-cache benchmark on one historical evidence archive: median export readback 1.0517 s to 0.6729 s (36.0% reduction); input exact read 0.4237 s to 0.4184 s (1.25%, inconclusive). No full-run acceleration claimed.

Production BLOCKED/NO-GO; R2 HOLD; G18 0/6; DAY08 and Stage71 NOT OPENED. No release or admission promotion. Private runtime, evidence and local identifiers are not included.
