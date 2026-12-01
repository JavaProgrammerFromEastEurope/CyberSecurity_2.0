#!/usr/bin/env python3
"""R13 R9 independent evidence comparator, no mutation or new network requests."""
from __future__ import annotations
import io,hashlib,json,zipfile
from pathlib import Path
R9_SHA='2d17dfc9806c0fa2ad534dad057a2080951457c6c82161021b42967d2728dd80'
R9_ZIP_SHA='ae98d33f6a3c228a4f7af761a841f01a730c3959f0b0345ac8f594aafdf3520d'
def sha(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def inspect(path,optional_r9_archive=None):
    if sha(path)!=R9_SHA:raise ValueError('R13_R9_EVIDENCE_SHA256_MISMATCH')
    if optional_r9_archive is not None and Path(optional_r9_archive).exists() and sha(optional_r9_archive)!=R9_ZIP_SHA:
        raise ValueError('R13_R9_ORIGINAL_SOURCE_SHA256_MISMATCH')
    found=[]; valid_summaries=0; malformed=0; results_three=0; b_fixture=0
    with zipfile.ZipFile(path) as outer:
        if outer.testzip() is not None:raise ValueError('R13_R9_EVIDENCE_CRC_FAIL')
        nested=[n for n in outer.namelist() if n.startswith('EVIDENCE/ZAP_FOCUSED_MAC_V75_PID_AB_') and n.endswith('.zip')]
        if not nested:raise ValueError('R13_R9_ZAP_RUNS_ABSENT')
        for n in nested:
            with zipfile.ZipFile(io.BytesIO(outer.read(n))) as inner:
                if inner.testzip() is not None:raise ValueError('R13_R9_NESTED_ZIP_CRC_FAIL')
                for member in inner.namelist():
                    if member.endswith('/V75_AB_SUMMARY.json'):
                        j=json.loads(inner.read(member));valid_summaries+=1
                        if j.get('status')=='AB_COMPLETE_PRODUCTION_NO_GO':b_fixture+=1
                    if member.endswith('/ZAP_FOCUSED_STATUS.json'):
                        d=json.loads(inner.read(member));a=d.get('ajax_spider',{});a=a if isinstance(a,dict) else {}
                        checks=d.get('checks',{});di=checks.get('ajax_diagnostic',{})
                        if a.get('numberOfResults')==3 or di.get('ajax_number_of_results')==3:results_three+=1
                        error=str(d.get('error'))
                        if 'AJAX_RESULT_URL_MALFORMED' in error:malformed+=1
                        found.append({'source':member,'ajax_number_of_results':di.get('ajax_number_of_results',a.get('numberOfResults')),'error':error,'overall':d.get('overall'),'r9_id_resolution':di.get('r9_ajax_message_id_lookup','NOT_OBSERVED')})
    if valid_summaries==0 or results_three==0:raise ValueError('R13_R9_HISTORICAL_AJAX_EVIDENCE_NOT_FOUND')
    return {'schema':'stage70-r13-r9-crosscheck-v1','sha256':R9_SHA,'summary_count':valid_summaries,'historic_three_ajax_records_observed':results_three,'message_id_url_resolution_in_this_evidence':'NOT_VERIFIED','historical_ajax_urls_gate':'NOT_VERIFIED','historical_ab_complete_classifications':b_fixture,'rows':found,'causality':'NOT_PROVEN','production':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED'}
