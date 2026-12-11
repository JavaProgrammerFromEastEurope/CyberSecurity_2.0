"""Fixed negative fixture, no real ZAP or Nuclei runtime."""
import json,pathlib,os,sys
import boundary,gate,watchdog

def main():
    gate.verify(gate.capture())
    root=pathlib.Path(__file__).resolve().parent
    result=boundary.probe((root/'scanners_original.py').read_bytes())
    result['meter_cases']=[watchdog.supervise(x,True) for x in ('unauthorized','wrong_path')]
    gate.verify(gate.capture())
    p=pathlib.Path(os.environ['DAY04_EVIDENCE_DIR'])/'boundary.json'
    with p.open('x') as f:json.dump(result,f,sort_keys=True);f.flush();os.fsync(f.fileno())
    return 0
if __name__=='__main__':raise SystemExit(main())
