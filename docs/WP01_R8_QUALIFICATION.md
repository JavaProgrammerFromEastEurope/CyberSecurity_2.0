# WP01 R8 — offline contract candidate

**WP01 BLOCKED_PARTIAL; WP02 NOT_OPENED; production BLOCKED/NO-GO.**

This Git integration publishes the exact R8 product source reconstructed from
the cumulative archive. It adds a portable regression test module covering
synthetic offline CLI contracts with disposable SQLite state (no scan execution).
Git CI is a software regression gate, not independent release acceptance.

## Provenance

| Artifact | SHA-256 |
| --- | --- |
| Cumulative WP01 R8 ZIP | `635e5f9b0af1d7ded0b9c2b6ca80929f455c5daa2e32ca35677d16727f76fec8` |
| Cumulative WP01 R7 ZIP | `2ee95955a95670abd4ef00d98422809467b5a455b76e3f1f6553d39ed21f722d` |
| Required historical R6 raw evidence ZIP | `0f97be033c54fe6fac28b4b293542a93443f9da4eef24fed47fed7776adf7e10` |
| R8 local wheel | `4479a4ea6a02181489cb33af075d5c4d632892797cc2ead5b51aeffbb9c97829` |
| R8 native evidence ZIP | `194bcb676064872ff5b07d802bb9f90f01581ba06213f07b731c969165f7ce24` |
| R8 native wheel (three builds) | `c72cc55b23eb1832f693af40eb642924f12698a8012c7998a15eaefb1515f7f2` |

Parent Git commit: `493c79e5d83b2201cf5371234b4dfef307a9962b`.
The original cumulative package retains all 233 RTM rows, 38 F01 rows,
historical failures, 12 previously scoped traces and evidence history.
Raw evidence and its potentially identifying host paths are not copied into
the public Git repository.

## Scope of the product fix

The CLI verifies reports without creating a database, rejects malformed
manifest types and encodings, rejects boolean sizes, and preflights static
path collisions before report export (including hardlinks, symbolic links,
database and SQLite sidecars, and incompatible parents). Distinct regular
outputs retain overwrite compatibility. This is not a kernel-enforced
TOCTOU boundary or a guarantee of atomic paired publication.

## Evidence scope

- Original R8 selected history: 816 PASS, including 270 earlier native PASS
  and 90 final R8 local PASS (three 18-test product and three 12-test validator
  cycles). Historical negative evidence retained.
- Subsequent user-provided Linux aarch64/Python 3.14.8 native R8 evidence:
  archive SHA-256, CRC, all 97 manifest entries, source receipt, three wheel
  byte digests, and exact wheel member payload equality with the local R8
  wheel verified. All three native test exits are zero, each reports 18 PASS
  and no failure/error/skip; 54 additional scoped native test successes.
  Installed payload and outside sentinel reported unchanged.
- The three new raw traces still require independent analysis. The native
  gate records exit 2 and `PASS_TRACE_REVIEW_PENDING`. No new full OS audit,
  independent host attestation, independent release binding, or formal F01
  credit is asserted. The native execution records report zero scans.
- Portable Git regression: 18 tests passed locally in one strict unittest
  cycle (Python 3.12; ResourceWarning and DeprecationWarning as errors).
  This is a new CI adaptation, not counted as duplicate acceptance credit.

Remaining: 5/38 (13.16%) F01 diagnostic directions; 9/38 (23.68%) F01
formal items based on historical credit; 17/18 (94.44%) work packages
remain unclosed. These are counts, not measured engineering effort.
The cumulative archive and raw evidence remain external inputs; an independent
release reviewer must verify the exact native evidence and complete binding.
