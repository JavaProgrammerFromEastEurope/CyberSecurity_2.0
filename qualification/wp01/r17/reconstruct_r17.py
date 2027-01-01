"""Reconstruct exact source from nested R15 candidate and R17 two-file overlay."""
import argparse,pathlib,sys
ROOT=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'review'))
import qualification_r9 as q
PARENT='38310a5199af021806656a9f4c61ec80c9ae570c883c4aaf40be4e797034725e'
INTAKE='1d7217699db0cde2bd27a5547b72e1c12c876e1d8344d24fca3ec738e7ad0c2e'
ORIGINAL='f88bde1096527e2928700f72d0bc99b07c05fd8558316c9af38da936b88ad4b1'
OLD_WHEEL='afe3441e6ed026c23e0a99eccf36c8cf7351021a5a127039dfeaa959a3d8d1b6'
WHEEL='7d32dd0eee30261a3840e177da87e3793899e4c13a6cb05ca28510811920efb0'
CHANGED=('cybersec/analytics.py','cybersec/cli.py')
def original(parent):
    p=q.unpack(parent,PARENT)
    i=q.unpack(p['history/WP01_R15_Native_Evidence_Intake.zip'],INTAKE)
    return q.unpack(i['history/CyberSecurity_2.0_Accelerated_Roadmap_WP01_R15.zip'],ORIGINAL)
def source(parent,overlay):
    z=original(parent)
    old={n.removeprefix('source_template/'):v for n,v in z.items() if n.startswith('source_template/')}
    q.need(len(old)==93 and set(overlay)=={'src/'+n for n in CHANGED},'source/overlay roster')
    new={**old,**overlay}
    q.need({n for n in old if old[n]!=new[n]}==set(overlay),'source delta roster')
    return old,new,z
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--out',required=True,type=pathlib.Path);a=a.parse_args()
    p=(ROOT/'history/CyberSecurity_2.0_Accelerated_Roadmap_WP01_R16.zip').read_bytes()
    over={n:(ROOT/'overlay'/n).read_bytes() for n in ('src/'+x for x in CHANGED)}
    _,new,_=source(p,over)
    a.out.mkdir(parents=True,exist_ok=False)
    for n,b in new.items():
        dest=a.out/n;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(b)
    print('Reconstructed 93 source members; exact two-file R17 delta')
