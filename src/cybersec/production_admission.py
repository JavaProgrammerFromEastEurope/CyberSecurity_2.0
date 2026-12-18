"""Stage 64 mandatory production scanner gate: fail closed.

This guard is defense-in-depth, not OS MAC. Untrusted same-UID code can remove
an environment variable or import a legacy API. A production deployment MUST
enforce denial at the kernel and independent service-manager boundary.
"""
from __future__ import annotations

import os


class ProductionAdmissionDenied(PermissionError):
    pass


MODE_KEYS=('CYBERSEC_EXECUTION_MODE','CYBERSEC_RUNTIME_MODE')
# Historical unset/blank and explicitly nonproduction labels only; this is
# never an authorization to execute a scan.
NONPRODUCTION=frozenset(('', 'lab','diagnostic','test','development','dev','offline'))

def _modes():
    return tuple(os.environ.get(name,'').strip().casefold() for name in MODE_KEYS)

def production_requested() -> bool:
    """Read both historical and Stage 64 deployment modes for compatibility."""
    return any(v in ('prod','production') for v in _modes())


def require_production_admission(*, action: str) -> None:
    """Never grant production scanner execution from local process observations.

    Always refuse active production paths pending separately provisioned
    MAC, cgroup and signed, one-shot authorization integration in Stage 65.
    """
    # Snapshot both values; conflicting or unknown labels cannot bypass denial.
    modes=_modes()
    if any(v not in NONPRODUCTION for v in modes):
        raise ProductionAdmissionDenied(
            f'BLOCKED/NO-GO: {action} cannot be production-admitted by Stage 64; '
            'independent systemd/cgroup/LSM proof and signed per-attempt authority absent'
        )
