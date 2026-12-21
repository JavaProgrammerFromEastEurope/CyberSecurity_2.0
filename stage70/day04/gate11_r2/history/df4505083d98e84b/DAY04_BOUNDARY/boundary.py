"""Closed WP10 boundary. No scanner execution or network transport in this module."""
import ast,hashlib,types,sys
BLOB='06f4ba64a658dd3cb14bb1800c6533db1aa754eb'
COMMIT='9de9fe0c2fc4e31d695aa9f3bd4594a0a5ecf5dd'
REASON='DAY03_MATRIX_INCOMPLETE; MANDATORY_RUNTIME_ADMISSION_NOT_AVAILABLE'
OPERATIONS=('startup','passive','active','resume','api','legacy')
GATE={'production':'BLOCKED/NO-GO','active_scan':'NOT_RUN','general_scanner_admission':'BLOCKED','lab_admission':'BLOCKED','day03_matrix':'1/12','day05':'NOT_OPENED','stage71':'NOT_OPENED'}

def blob(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()

def deny(operation):
    if type(operation) is not str or operation not in OPERATIONS:raise PermissionError('UNKNOWN_OPERATION')
    raise PermissionError(REASON)

def execute(operation,callback=None):
    # Deliberately no dispatch branch: no approval or historical receipt admits a scanner.
    deny(operation)

def _transform(raw):
    tree=ast.parse(raw);classes=[n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='ZapPassiveAdapter']
    if len(classes)!=1:raise ValueError('ADAPTER_SHAPE')
    cls=classes[0]; methods={}
    for node in cls.body:
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and node.name in ('run','_api'):
            if node.name in methods or not isinstance(node,ast.FunctionDef) or node.decorator_list:raise ValueError('METHOD_SHAPE')
            methods[node.name]=node
    if set(methods)!={'run','_api'}:raise ValueError('METHOD_SET')
    # Replace only two method bodies in a separate candidate, keep all signatures and other code.
    lines=raw.splitlines(keepends=True)
    for n in sorted(methods.values(),key=lambda x:x.lineno,reverse=True):
        start=n.body[0].lineno-1; end=n.end_lineno
        if start<=n.lineno-1 or n.body[0].col_offset!=8:raise ValueError('METHOD_LAYOUT')
        lines[start:end]=[('        raise PermissionError('+repr(REASON)+')\n').encode()]
    out=b''.join(lines);ast.parse(out);return out

def candidate(raw):
    if type(raw) is not bytes or blob(raw)!=BLOB:raise ValueError('GIT_BLOB_PIN')
    return _transform(raw)

def probe(raw):
    """Exercise exact patched adapter only; record any process/network events in tested paths."""
    patched=candidate(raw);name='_day04_closed_adapter';module=types.ModuleType(name);sys.modules[name]=module
    try:exec(compile(patched,'<closed-candidate>','exec'),module.__dict__)
    finally:sys.modules.pop(name,None)
    a=module.ZapPassiveAdapter(api_url='http://127.0.0.1:8080',api_key='');ctx=module.ScanContext(1,'http://127.0.0.1:8080/','zap',{'authorized':True})
    events=[];armed=[False]
    def hook(event,args):
        if armed[0] and (event.startswith('socket.') or event in ('subprocess.Popen','os.system','os.exec','os.posix_spawn','os.fork','os.forkpty')):
            events.append(event);raise RuntimeError('UNEXPECTED_EXEC_OR_NETWORK')
    sys.addaudithook(hook)
    results={};cases={k:lambda k=k:execute(k,lambda:None) for k in OPERATIONS}
    cases.update({'adapter_run':lambda:a.run(ctx),'adapter_api':lambda:a._api('core','view','version'),'registry_run':lambda:module.default_registry().get('zap').run(ctx)})
    armed[0]=True
    try:
        for k,fn in cases.items():
            try:fn()
            except PermissionError as e:
                if str(e)!=REASON:raise
                results[k]='REJECTED_BEFORE_IO'
            else:raise ValueError('FALSE_ADMISSION '+k)
    finally:armed[0]=False
    if events:raise ValueError('UNEXPECTED_IO')
    return {'cases':results,'io_events':events,'original_blob':blob(raw),'candidate_sha256':hashlib.sha256(patched).hexdigest(),'scanner_starts':0,**GATE}
