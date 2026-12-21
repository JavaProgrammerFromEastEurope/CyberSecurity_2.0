"""Read-only bounded source lineage inventory. Not a whole-repository call graph."""
import argparse,hashlib,io,json,re,zipfile,ast,pathlib
P=pathlib.Path
PAT=re.compile(r'(?i)ZAP|zaproxy|ZapPassiveAdapter|zap_focus|zap[_-]?api|ajaxSpider')
EXEC=re.compile(r'(?i)subprocess\.|os\.system|os\.exec|docker|urlopen|requests\.|ssh|scp|exec\b|def .*api|def .*run')
def scan(raw):
    seen=set();files={};archives=[];skipped=[];total=0
    def visit(data,path,depth):
        nonlocal total
        if depth>40:raise ValueError('DEPTH')
        sha=hashlib.sha256(data).hexdigest()
        if sha in seen:return
        seen.add(sha);total+=len(data)
        if total>700_000_000:raise ValueError('TOTAL_BUDGET')
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            if z.testzip() is not None:raise ValueError('CRC '+path)
            archives.append({'path':path,'sha256':sha});parts={}
            for i in z.infolist():
                n=i.filename;lo=n.lower();p=P(n)
                if i.is_dir():continue
                if i.file_size>50_000_000:raise ValueError('ENTRY_LIMIT')
                if any(x.lower() in ('qa','evidence','__macosx','__pycache__') or x.lower().startswith('qa_') for x in p.parts):continue
                if lo.endswith('.zip'):
                    if any(x in lo for x in ('qa_and_evidence','qa_exact','evidence','checksum')):continue
                    visit(z.read(i),path+'!'+n,depth+1)
                elif re.search(r'\.part\d+$',lo):
                    m=re.search(r'\.part(\d+)$',n);parts.setdefault(p.name[:-(len(m[0]))],[]).append((int(m[1]),z.read(i)))
                elif p.suffix.lower() in ('.py','.sh','.command','.yaml','.yml'):
                    content=z.read(i);digest=hashlib.sha256(content).hexdigest()
                    if digest in files:continue
                    t=content.decode(errors='replace');lines=t.splitlines()
                    matches=[{'line':k,'text':s.strip()[:240]} for k,s in enumerate(lines,1) if PAT.search(s) and EXEC.search(s)]
                    if PAT.search(t):files[digest]={'path':path+'!'+n,'sha256':digest,'lines':len(lines),'execution_indicators':matches,'test_file':p.name.startswith('test_') or 'tests' in p.parts}
            for name,group in parts.items():
                group.sort();
                if [x[0] for x in group]!=list(range(len(group))):skipped.append({'path':path+'!'+name,'reason':'INCOMPLETE_SPLIT'});continue
                data=b''.join(x[1] for x in group)
                if zipfile.is_zipfile(io.BytesIO(data)):visit(data,path+'!'+name+'[reconstructed]',depth+1)
                else:skipped.append({'path':path+'!'+name,'reason':'NON_ZIP_SPLIT'})
    visit(raw,'SOURCE',0);return {'classification':'STATIC_SOURCE_LINEAGE_INVENTORY_NOT_EXHAUSTIVE_REPOSITORY_AUDIT','archives':archives,'zap_related_unique_files':list(files.values()),'skipped':skipped,'production':'BLOCKED/NO-GO'}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('source',type=P);a=p.parse_args();print(json.dumps(scan(a.source.read_bytes()),indent=2))
