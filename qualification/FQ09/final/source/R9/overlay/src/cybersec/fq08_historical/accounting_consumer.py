"""Offline synthetic reporting facade. No production admission authority."""
import json
from .accounting_contract import review

def snapshot(path, *, profile):
    report = review(path, profile=profile)
    if report['schema'] != 'FQ08-ACC/1':
        raise ValueError('unsupported accounting schema')
    return {'schema':'FQ08-CONSUMER/1', 'scope':'LOCAL_SYNTHETIC',
            'production':'BLOCKED/NO-GO', 'accounting':report}

def json_report(path, *, profile):
    return json.dumps(snapshot(path, profile=profile), sort_keys=True,
                      ensure_ascii=True, allow_nan=False)

def dashboard(path, *, profile):
    view = snapshot(path, profile=profile)
    a = view['accounting']
    d = a['detail'] if profile == 'canonical' else a['historical_claims']
    return {'schema':view['schema'], 'scope':view['scope'],
            'production':view['production'], 'profile':profile,
            'verified_local_pass':a['verified_local_pass'],
            'historical_claims':a['historical_claims'],
            'conflicts':d['conflicts'],
            'missing':d['missing' if profile == 'canonical' else 'missing_slots']}
