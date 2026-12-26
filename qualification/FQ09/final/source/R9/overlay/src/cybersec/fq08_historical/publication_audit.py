"""Read-only inventory of a trusted local report directory; no automatic adoption."""
from pathlib import Path
from . import publication_ledger as ledger


def inspect(root):
    root = Path(root)
    if not root.is_dir():
        raise ValueError('missing report directory')
    with ledger.pub.locked(root):
        state = ledger.diagnostic_state(root)
        rows = {}
        for key, receipt in state['operations'].items():
            status = receipt['status']
            if status == 'CANCELLED':
                classification = 'CANCELLED_RETAINED'
            elif 'binding' not in receipt:
                classification = 'PREPARED_REVIEW'
                if status == 'COMMITTED':
                    try:
                        ledger.pair(root, receipt)
                    except (ValueError, OSError):
                        classification = 'LEGACY_INVALID'
                    else:
                        classification = 'LEGACY_UNBOUND'
            else:
                try:
                    ledger.pair(root, receipt)
                except (ValueError, OSError):
                    classification = 'BOUND_INVALID'
                else:
                    classification = 'BOUND_VALID' if status == 'COMMITTED' else 'PREPARED_BOUND_REVIEW'
            rows[key] = classification
        known = {r['generation'] for r in state['operations'].values()}
        orphans = sorted(p.name for p in root.glob('generation-*') if p.name not in known)
        return {'current': state['current'], 'operations': rows, 'orphans': orphans,
                'production': 'BLOCKED/NO-GO'}
