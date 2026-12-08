import argparse
from . import importers
from .bridge import ghidra as ghidra_bridge, capstone as capstone_bridge, rewind as rewind_bridge, csharp as csharp_bridge
from .store import connect
from .core.sqlite import SQLiteEvidenceReader, SQLiteEvidenceWriter
from .merge import index_instruction_claims
from .check import compile_check
import json

def main():
    p=argparse.ArgumentParser(prog='arc'); sub=p.add_subparsers(dest='command',required=True)
    def command(name):
        q=sub.add_parser(name); q.add_argument('workspace',help='SQLite workspace path'); return q
    command('init')
    for name in ('metadata','candidates','dossier'):
        command(name).add_argument('input')
    q=command('ghidra'); q.add_argument('input'); q.add_argument('--binary',required=True); q.add_argument('--address-offset',required=True,type=lambda x:int(x,0),help='Ghidra address minus ELF VA; use 0 only if verified')
    q=command('capstone'); q.add_argument('binary'); q.add_argument('address'); q.add_argument('size',type=lambda x:int(x,0)); q.add_argument('--range-source')
    q=command('ilspy'); q.add_argument('input'); q.add_argument('entity_id'); q.add_argument('--version',required=True); q.add_argument('--assembly',required=True); q.add_argument('--role',choices=['candidate','reference','unknown'],default='unknown')
    q=command('rewind'); q.add_argument('input'); q.add_argument('entity_id'); q.add_argument('--method',required=True); q.add_argument('--version',required=True); q.add_argument('--binary',required=True); q.add_argument('--start-line',type=int); q.add_argument('--end-line',type=int)
    q=command('csharp'); q.add_argument('input'); q.add_argument('entity_id'); q.add_argument('--method',required=True); q.add_argument('--binary',required=True); q.add_argument('--role',choices=['candidate','corrected','reference','unknown'],default='candidate'); q.add_argument('--label',default=''); q.add_argument('--start-line',type=int); q.add_argument('--end-line',type=int)
    q=command('compile-check'); q.add_argument('observation_id',type=int); q.add_argument('--dotnet',default='dotnet'); q.add_argument('--sdk-version',default=''); q.add_argument('--framework-ref-dir',default=''); q.add_argument('--reference',action='append',default=[]); q.add_argument('--reference-dir',action='append',default=[]); q.add_argument('--source',action='append',default=[]); q.add_argument('--langversion',default='latest'); q.add_argument('--timeout',type=int,default=60)
    q=command('claims-index'); q.add_argument('entity_id'); q.add_argument('observation_ids',nargs='+',type=int); q.add_argument('--instruction-limit',type=int,default=1000); q.add_argument('--instruction-offset',type=int,default=0)
    command('serve')
    a=p.parse_args()
    if a.command=='serve':
        from .server import serve
        serve(a.workspace); return
    c=connect(a.workspace)
    try:
        with c:
            if a.command=='init': print('Workspace initialized:',a.workspace)
            elif a.command=='ghidra': print(ghidra_bridge.ghidra(SQLiteEvidenceWriter(c),a.input,a.address_offset,a.binary))
            elif a.command=='capstone': print(capstone_bridge.capstone(SQLiteEvidenceWriter(c),a.binary,a.address,a.size,a.range_source))
            elif a.command=='rewind':
                if SQLiteEvidenceReader(c).entity(a.entity_id) is None: raise ValueError('unknown entity')
                print(rewind_bridge.rewind(SQLiteEvidenceWriter(c),a.input,a.entity_id,a.method,a.version,a.binary,a.start_line,a.end_line))
            elif a.command=='csharp':
                if SQLiteEvidenceReader(c).entity(a.entity_id) is None: raise ValueError('unknown entity')
                print(csharp_bridge.csharp(SQLiteEvidenceWriter(c),a.input,a.entity_id,a.method,a.binary,a.role,a.label,a.start_line,a.end_line))
            elif a.command=='ilspy': print(importers.ilspy(c,a.input,a.entity_id,a.version,a.assembly,a.role))
            elif a.command=='compile-check': print(json.dumps(compile_check(SQLiteEvidenceReader(c),SQLiteEvidenceWriter(c),a.observation_id,a.dotnet,a.sdk_version,a.framework_ref_dir,a.reference,a.reference_dir,a.source,a.langversion,a.timeout),ensure_ascii=False))
            elif a.command=='claims-index': print(json.dumps(index_instruction_claims(SQLiteEvidenceReader(c),SQLiteEvidenceWriter(c),a.entity_id,a.observation_ids,a.instruction_limit,a.instruction_offset),ensure_ascii=False))
            else: print(getattr(importers,a.command)(c,a.input))
    finally: c.close()
if __name__=='__main__': main()
