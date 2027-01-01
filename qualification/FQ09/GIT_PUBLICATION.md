# FQ09 №18 R5 — cumulative source publication

Base commit: c9cb80aac257f803f8bad224be058f7fa8bab5b9 (tree 74f3d9eb267ed804aa40dbea8aff143b5920e0e0).

The exact R5 overlay is applied to src/cybersec. The entire R5 qualification tree is retained here, including schemas, tests, runner, historical archives and negative evidence. Original release and local evidence with SHA-256 are in release/.

R5 local: 33 PASS, 0 ERROR, 0 FAIL. R5 Ubuntu pending. Inherited accounting after local R5: 6345 historical tests, 3554 additional PASS, 43 ERROR, 3 FAIL. No new tests executed for this Git publication. FQ09 85%, global qualification 16.82%. Historical equivalence and complete TOCTOU protection not established. Production BLOCKED/NO-GO; Stage 71 HOLD; №19 and R34 not opened.

Run the qualification using `bash qualification/FQ09/run_evidence.sh /path/to/venv/bin/python` in the authorized laboratory. Original evidence is historical and is not a new attestation.
