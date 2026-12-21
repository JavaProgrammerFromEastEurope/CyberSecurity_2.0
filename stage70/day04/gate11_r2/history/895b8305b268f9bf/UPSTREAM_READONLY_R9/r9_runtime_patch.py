#!/usr/bin/env python3
"""R9: strictly resolve ZAP AJAX message IDs via read-only core.view.message.

Source-to-source patch for an SHA-pinned temporary V75 copy. Refuses any
unknown schema, relative URL, unapproved host, malformed ID, or API failure.
No ZAP message body or URL is saved in *new* R9 diagnostic metadata.
"""
from __future__ import annotations
import hashlib,json
from pathlib import Path

PIN_R8_ZAP='1b594e4fbbafda52d4816cd25d2b0cf8f5db45d8da4b795d62af51c190f477f6'

def sha(buf):return hashlib.sha256(buf).hexdigest()

def swap(buf,old,new,name):
    s=buf.decode('utf-8','strict')
    if s.count(old)!=1:raise ValueError('R9_UNEXPECTED_ANCHOR_'+name)
    out=s.replace(old,new,1).encode('utf-8')
    compile(out,name+'.py','exec')
    return out

ALLOWED_VIEW_ANCHOR="            ('ajaxSpider','view','results')}"
ALLOWED_VIEW_NEW="            ('ajaxSpider','view','results'),\n            ('core','view','message')}"

RESULT_ANCHOR="""                url=item if isinstance(item,str) else item.get('url') if isinstance(item,dict) else None
                gate(isinstance(url,str),'AJAX_RESULT_URL_MALFORMED')
"""
RESULT_REPLACEMENT="""                url=r9_resolve_ajax_url(item,api,diagnostics)
                gate(isinstance(url,str),'AJAX_RESULT_URL_MALFORMED')
"""

HELPER_ANCHOR='def monitor_state()->dict:\n'
HELPER='''def r9_resolve_ajax_url(item,api,diagnostics=None):
    """Strictly resolve a verified in-memory ZAP AJAX result. No new HTTP scan.

    ZAP AJAX result records may contain an HTTP message ID, not a URL. An
    accepted URL MUST be recovered using the documented read-only ZAP core
    message view. Raw requestHeader, id and URL are never recorded here.
    Caller performs the existing full literal fixture scope check afterwards.
    """
    from urllib.parse import urlsplit
    if type(item) is str:return item
    gate(type(item) is dict,'R9_AJAX_RESULT_UNKNOWN_TYPE')
    if 'url' in item:
        gate(type(item['url']) is str,'R9_AJAX_URL_FIELD_NOT_STRING')
        return item['url']
    mid=item.get('id')
    gate((type(mid) is int or type(mid) is str) and
         re.fullmatch(r'[1-9][0-9]{0,8}',str(mid)) is not None,
         'R9_AJAX_MESSAGE_ID_INVALID')
    if diagnostics is not None:
        rec=diagnostics.setdefault('r9_ajax_message_id_lookup',
            {'schema':'stage70-r9-id-only','attempts':0,'resolved':0,
             'method':'ZAP_CORE_VIEW_MESSAGE_READONLY'})
        rec['attempts']+=1
    message=api.call('core','view','message',{'id':str(mid)}).get('message')
    gate(type(message) is dict,'R9_AJAX_MESSAGE_SCHEMA_UNKNOWN')
    if 'id' in message:
        gate(str(message['id'])==str(mid),'R9_AJAX_MESSAGE_ID_MISMATCH')
    head=message.get('requestHeader')
    gate(type(head) is str and 0<len(head)<=8192,
         'R9_AJAX_MESSAGE_REQUEST_HEADER_INVALID')
    # Only use a single, complete HTTP request line. Never infer host from
    # request headers or convert origin-form paths to assumed absolute URLs.
    line=head.split('\\n',1)[0].rstrip('\\r')
    match=re.fullmatch(r'(GET|HEAD|POST) (http://[^\\s]+) HTTP/1\\.[01]',line)
    gate(match is not None,'R9_AJAX_REQUEST_LINE_UNVERIFIED')
    url=match.group(2)
    # Independently verify exact internal fixture scope, even when an ID
    # resolves; the existing caller repeats the same scope gate.
    try:
        parsed=urlsplit(url)
        in_scope=(parsed.scheme=='http' and parsed.hostname=='day03-target' and
                  parsed.port==8080 and parsed.username is None and
                  parsed.password is None and parsed.path.startswith('/') and
                  not parsed.fragment)
    except ValueError:
        in_scope=False
    gate(in_scope,'AJAX_OUT_OF_SCOPE_RESULT_REFUSED')
    if diagnostics is not None:rec['resolved']+=1
    return url

'''
# helper uses urlsplit: the existing run_ajax_supported_api imports it locally.
# Give the helper a local import, leaving the global import set unchanged.


def patch_zap(raw):
    if sha(raw)!=PIN_R8_ZAP:raise ValueError('R9_UNEXPECTED_R8_ZAP_SHA256')
    s=swap(raw,ALLOWED_VIEW_ANCHOR,ALLOWED_VIEW_NEW,'core_message_read_only_allowlist')
    s=swap(s,RESULT_ANCHOR,RESULT_REPLACEMENT,'ajax_id_resolution')
    s=swap(s,HELPER_ANCHOR,HELPER+HELPER_ANCHOR,'ajax_id_helper')
    return s

def apply_r9_runtime(project,record=None):
    project=Path(project)
    path=project/'zap_focus_vm.py';manifest=project/'SOURCE_SHA256.json'
    data=json.loads(manifest.read_text('utf-8'))
    before=path.read_bytes()
    if data.get('files',{}).get(path.name)!=PIN_R8_ZAP or sha(before)!=PIN_R8_ZAP:
        raise ValueError('R9_PREEXISTING_SOURCE_NOT_VERIFIED')
    after=patch_zap(before)
    path.write_bytes(after)
    data['files'][path.name]=sha(after)
    sums=project/'SHA256SUMS.txt'
    lines=sums.read_text('ascii').splitlines()
    names=[line.split('  ',1)[1] for line in lines if line.count('  ')==1]
    if len(names)!=len(lines) or len(names)!=len(set(names)) or set(names)|{'SHA256SUMS.txt'}!=set(data['files']):
        raise ValueError('R9_INCONSISTENT_SOURCE_FILESET')
    for name in names:
        member=project/name
        if '..' in Path(name).parts or member.is_symlink() or not member.is_file():
            raise ValueError('R9_INVALID_SOURCE_MEMBER')
    sums.write_text(''.join(sha((project/name).read_bytes())+'  '+name+'\n' for name in names),'ascii')
    data['files']['SHA256SUMS.txt']=sha(sums.read_bytes())
    manifest.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n','utf-8')
    for name,expected in data['files'].items():
        if sha((project/name).read_bytes())!=expected:raise ValueError('R9_SOURCE_HASH_MISMATCH')
    proof={'schema':'stage70-r9-strict-ajax-message-resolution',
           'base_sha256':PIN_R8_ZAP,'patched_sha256':sha(after),
           'manifest_sha256':sha(manifest.read_bytes()),
           'read_only_api':'core.view.message',
           'scope':'EXACT_INTERNAL_FIXTURE_ONLY',
           'invalid_ids_out_of_scope':'BLOCKED',
           'original_R8_and_history':'IMMUTABLE',
           'production':'BLOCKED/NO-GO','day04':'NOT_RUN','stage71':'NOT_OPENED'}
    if record is not None:(Path(record)/'R9_AJAX_MESSAGE_ID_POLICY.json').write_text(json.dumps(proof,indent=2,sort_keys=True)+'\n','utf-8')
    return proof
