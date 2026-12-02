# Publication policy

Public material should be limited to reviewed architecture, non-sensitive source and documentation, synthetic examples, aggregate test results with limitations, and confirmed development status. Raw laboratory evidence, original databases, logs, screenshots, tokens, private keys, personal data, internal host details, and non-public vulnerability reproductions belong in access-controlled storage.

Before publishing any additional source: review the exact allowlisted files; inspect for embedded secrets, personal data, operational target information and sensitive exploit details; verify third-party distribution rights and notices; verify hashes and Git index contents; and record the actual remote commit. Do not upload nested historical archives or automatically publish all outputs. A .gitignore is a precaution, not a secret scanner or a removal mechanism.

If a credential has been exposed, revoke or rotate it and follow GitHub's sensitive-data removal guidance. A new commit does not erase older copies or forks. Do not rewrite history without explicit approval and an impact review.

Retain original test evidence and failed runs privately. Publish accurate summaries and do not claim readiness until all applicable gates pass.
