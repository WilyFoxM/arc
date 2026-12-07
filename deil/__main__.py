import argparse
from . import importers
from .store import connect

def main():
    p=argparse.ArgumentParser(prog='deil'); sub=p.add_subparsers(dest='command',required=True)
    def command(name):
        q=sub.add_parser(name); q.add_argument('workspace',help='SQLite workspace path'); return q
    command('init')
    for name in ('metadata','candidates','dossier'):
        command(name).add_argument('input')
    q=command('ghidra'); q.add_argument('input'); q.add_argument('--binary',required=True); q.add_argument('--address-offset',required=True,type=lambda x:int(x,0),help='Ghidra address minus ELF VA; use 0 only if verified')
    q=command('capstone'); q.add_argument('binary'); q.add_argument('address'); q.add_argument('size',type=lambda x:int(x,0)); q.add_argument('--range-source')
    q=command('ilspy'); q.add_argument('input'); q.add_argument('entity_id'); q.add_argument('--version',required=True); q.add_argument('--assembly',required=True); q.add_argument('--role',choices=['candidate','reference','unknown'],default='unknown')
    command('serve')
    a=p.parse_args()
    if a.command=='serve':
        from .server import serve
        serve(a.workspace); return
    c=connect(a.workspace)
    try:
        with c:
            if a.command=='init': print('Workspace initialized:',a.workspace)
            elif a.command=='ghidra': print(importers.ghidra(c,a.input,a.address_offset,a.binary))
            elif a.command=='capstone': print(importers.capstone(c,a.binary,a.address,a.size,a.range_source))
            elif a.command=='ilspy': print(importers.ilspy(c,a.input,a.entity_id,a.version,a.assembly,a.role))
            else: print(getattr(importers,a.command)(c,a.input))
    finally: c.close()
if __name__=='__main__': main()
