"""Read-only inventory of installed argparse leaf contracts; no dispatch."""
import argparse,json,sys
from cybersec.cli import build_parser
def walk(parser,prefix=''):
    branches=[a for a in parser._actions if isinstance(a,argparse._SubParsersAction)]
    if branches:
        for a in branches:
            for n,p in a.choices.items():yield from walk(p,(prefix+' '+n).strip())
    else:
        yield {'path':prefix,'options':[{'dest':a.dest,'flags':a.option_strings,'required':a.required,'choices':list(a.choices) if a.choices is not None else None,'default':a.default if isinstance(a.default,(str,int,float,bool,type(None))) else str(a.default),'nargs':a.nargs} for a in parser._actions if a.dest!='help']}
if __name__=='__main__':print(json.dumps(sorted(walk(build_parser()),key=lambda x:x['path']),indent=2))
