"""Native parser preflight only. No target, scan, install, or update."""
import hashlib,json,os,pathlib,platform,re,stat,subprocess,tempfile,sys
BIN_SHA='f27098e0be0cc370af52274611608ad61896d7f0a024e35b136327d39e725477'
TEMPLATE_SHA='d1d5f615b6f75af4414fe5d20908f761f6da82962d23e922071226c77ba2619d'
VERSION='3.11.1'
def sha(data): return hashlib.sha256(data).hexdigest()
def require(ok,reason):
    if not ok: raise ValueError(reason)
def command(args,env,cwd,seconds):
    try:
        p=subprocess.run(args,env=env,cwd=cwd,stdin=subprocess.DEVNULL,capture_output=True,timeout=seconds)
        return {'exit_code':p.returncode,'stdout':p.stdout.decode(errors='replace'),'stderr':p.stderr.decode(errors='replace')}
    except subprocess.TimeoutExpired as e:
        return {'exit_code':124,'stdout':(e.stdout or b'').decode(errors='replace'),'stderr':(e.stderr or b'').decode(errors='replace')}
def text(r): return r['stdout']+'\n'+r['stderr']
def version_ok(r): return r['exit_code']==0 and re.search(r'(?<![\d.])v?3\.11\.1(?![\d.])',text(r)) is not None
def parser_ok(r): return r['exit_code']==0 and 'All templates validated successfully' in text(r) and 'encountered errors while performing template validation' not in text(r)
def validate_file(path,pin,executable=False):
    s=path.lstat();require(stat.S_ISREG(s.st_mode) and not path.is_symlink(),'NOT_REGULAR');require(s.st_uid==os.geteuid() and not s.st_mode&0o022 and s.st_nlink==1,'UNSAFE_FILE');require(sha(path.read_bytes())==pin,'HASH_MISMATCH')
    if executable: require(os.access(path,os.X_OK),'NOT_EXECUTABLE')
def run(template):
    result={'classification':'NATIVE_PARSER_ONLY','production':'BLOCKED/NO-GO','stage71':'NOT_OPENED','active_scan':'NOT_RUN','nuclei_scan':'NOT_RUN','day03_matrix':'1/12','lab_admission':'BLOCKED','egress_enforcement':'NOT_VERIFIED','pid_policy':384,'pid_os_enforcement':'NOT_VERIFIED','parser':'BLOCKED'}
    try:
        require(platform.system()=='Linux' and platform.machine()=='aarch64','LINUX_ARM64_REQUIRED');require(sha(template)==TEMPLATE_SHA,'TEMPLATE_PIN')
        binary=pathlib.Path.home()/'.local/opt/nuclei-3.11.1/nuclei';validate_file(binary,BIN_SHA,True);result.update(binary_sha256=BIN_SHA,template_sha256=TEMPLATE_SHA,architecture=platform.machine())
        with tempfile.TemporaryDirectory(prefix='day04_parser_') as td:
            work=pathlib.Path(td);path=work/'marker.yaml';path.write_bytes(template)
            env={'HOME':td,'XDG_CONFIG_HOME':td,'XDG_CACHE_HOME':td,'XDG_DATA_HOME':td,'PATH':'/usr/bin:/bin','LANG':'C','NO_COLOR':'1'}
            v=command([str(binary),'-version','-duc'],env,td,30);result['version']=v;require(version_ok(v),'VERSION_UNVERIFIED')
            validate_file(binary,BIN_SHA,True);require(sha(path.read_bytes())==TEMPLATE_SHA,'TEMPLATE_CHANGED')
            r=command([str(binary),'-validate','-t',str(path),'-duc','-ni'],env,td,60);result['validation']=r;require(parser_ok(r),'PARSER_UNVERIFIED')
            validate_file(binary,BIN_SHA,True);require(sha(path.read_bytes())==TEMPLATE_SHA,'TEMPLATE_CHANGED')
        result['parser']='PASS';return result,0
    except (ValueError,OSError) as e:
        result['reason']=str(e);return result,4
