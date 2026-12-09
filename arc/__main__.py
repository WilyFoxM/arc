import argparse
from . import importers
from .bridge import ghidra as ghidra_bridge, capstone as capstone_bridge, rewind as rewind_bridge, csharp as csharp_bridge
from .store import connect
from .core.sqlite import SQLiteEvidenceReader, SQLiteEvidenceWriter
from .merge import index_instruction_claims, index_call_claims, associate_call_claims
from .check import compile_check
import json

def main():
    p=argparse.ArgumentParser(prog='arc'); sub=p.add_subparsers(dest='command',required=True)
    def command(name):
        q=sub.add_parser(name); q.add_argument('workspace',help='SQLite workspace path'); return q
    command('init')
    q=command('source-tree'); q.add_argument('root'); q.add_argument('--batch-size',type=int,default=100)
    q=command('roslyn-tree-check'); q.add_argument('root'); q.add_argument('--dotnet',required=True); q.add_argument('--references-dir',required=True); q.add_argument('--extra-reference-dir',action='append',default=[]); q.add_argument('--langversion',default='9'); q.add_argument('--timeout',type=int,default=180); q.add_argument('--assembly'); q.add_argument('--unsafe',action='store_true')
    q=command('rewind-batch'); q.add_argument('game'); q.add_argument('metadata_snapshot'); q.add_argument('--binary',required=True); q.add_argument('--metadata',required=True); q.add_argument('--dotnet',required=True); q.add_argument('--rewind',required=True); q.add_argument('--extractor',required=True); q.add_argument('--output',required=True); q.add_argument('--memory-mib',type=int,default=8192); q.add_argument('--timeout',type=int,default=1800); q.add_argument('--assembly'); q.add_argument('--threads',type=int,default=2); q.add_argument('--recovery-window',type=int,default=4096); q.add_argument('--recovery-chunk',type=int,default=128); q.add_argument('--il-extractor'); q.add_argument('--classes'); q.add_argument('--reconstruct-state-machines',action='store_true'); q.add_argument('--extra-reference-dir',action='append',default=[])
    q=command('rewind-batch-status'); q.add_argument('metadata_snapshot'); q.add_argument('--offset',type=int,default=0); q.add_argument('--limit',type=int,default=25); q.add_argument('--output')
    q=command('rewind-log-index'); q.add_argument('metadata_snapshot'); q.add_argument('--output',required=True)
    q=command('rewind-il-index'); q.add_argument('run_snapshot'); q.add_argument('--metadata',required=True); q.add_argument('--classes',required=True); q.add_argument('--dotnet',required=True); q.add_argument('--extractor',required=True); q.add_argument('--timeout',type=int,default=600)
    q=command('r2unity-classes'); q.add_argument('input'); q.add_argument('--metadata',required=True); q.add_argument('--binary',required=True); q.add_argument('--version',required=True)
    q=command('metadata-method-index'); q.add_argument('metadata_snapshot')
    q=command('verify-apk-inputs'); q.add_argument('apk'); q.add_argument('--binary',required=True); q.add_argument('--metadata',required=True); q.add_argument('--abi',default='arm64-v8a')
    q=command('binary-artifact'); q.add_argument('input'); q.add_argument('--role',required=True); q.add_argument('--chunk-size',type=int,default=262144)
    q=command('source-type-candidates'); q.add_argument('metadata_snapshot'); q.add_argument('source_root')
    q=command('csharp-syntax-index'); q.add_argument('source_root'); q.add_argument('--dotnet',required=True); q.add_argument('--extractor',required=True); q.add_argument('--timeout',type=int,default=600)
    q=command('declaration-candidates'); q.add_argument('metadata_snapshot'); q.add_argument('syntax_snapshot')
    q=command('declaration-coverage'); q.add_argument('syntax_snapshot'); q.add_argument('metadata_snapshots',nargs='+')
    q=command('native-candidates'); q.add_argument('input'); q.add_argument('metadata_snapshot'); q.add_argument('--metadata',required=True); q.add_argument('--binary',required=True); q.add_argument('--provenance',default='')
    q=command('elf-native-slices'); q.add_argument('native_snapshot'); q.add_argument('--binary',required=True); q.add_argument('--max-bytes',type=int,default=4096); q.add_argument('--batch-size',type=int,default=100)
    q=command('elf-slice-calls'); q.add_argument('slices_snapshot'); q.add_argument('--batch-size',type=int,default=100)
    q=command('ghidra-page'); q.add_argument('input'); q.add_argument('--binary',required=True); q.add_argument('--analysis-status',default='unknown')
    q=command('pe-native-body'); q.add_argument('native_snapshot'); q.add_argument('method_index',type=int); q.add_argument('--binary',required=True); q.add_argument('--address'); q.add_argument('--preview-bytes',type=int,default=64); q.add_argument('--max-bytes',type=int,default=65536)
    q=command('pe-field-layout'); q.add_argument('metadata_snapshot'); q.add_argument('type_index',type=int); q.add_argument('--binary',required=True); q.add_argument('--registration-rva')
    q=command('pe-body-references'); q.add_argument('body_observation_id',type=int); q.add_argument('--layout-observation-id',type=int)
    q=command('native-load-compare-index'); q.add_argument('observation_id',type=int); q.add_argument('load_address'); q.add_argument('--max-instructions',type=int,default=16)
    for name in ('metadata','candidates','dossier'):
        command(name).add_argument('input')
    q=command('ghidra'); q.add_argument('input'); q.add_argument('--binary',required=True); q.add_argument('--address-offset',required=True,type=lambda x:int(x,0),help='Ghidra address minus ELF VA; use 0 only if verified')
    q=command('capstone'); q.add_argument('binary'); q.add_argument('address'); q.add_argument('size',type=lambda x:int(x,0)); q.add_argument('--range-source')
    q=command('ilspy'); q.add_argument('input'); q.add_argument('entity_id'); q.add_argument('--version',required=True); q.add_argument('--assembly',required=True); q.add_argument('--role',choices=['candidate','reference','unknown'],default='unknown')
    q=command('rewind'); q.add_argument('input'); q.add_argument('entity_id'); q.add_argument('--method',required=True); q.add_argument('--version',required=True); q.add_argument('--binary',required=True); q.add_argument('--start-line',type=int); q.add_argument('--end-line',type=int)
    q=command('csharp'); q.add_argument('input'); q.add_argument('entity_id'); q.add_argument('--method',required=True); q.add_argument('--binary',required=True); q.add_argument('--role',choices=['candidate','corrected','reference','unknown'],default='candidate'); q.add_argument('--label',default=''); q.add_argument('--start-line',type=int); q.add_argument('--end-line',type=int)
    q=command('compile-check'); q.add_argument('observation_id',type=int); q.add_argument('--dotnet',default='dotnet'); q.add_argument('--sdk-version',default=''); q.add_argument('--framework-ref-dir',default=''); q.add_argument('--reference',action='append',default=[]); q.add_argument('--reference-dir',action='append',default=[]); q.add_argument('--source',action='append',default=[]); q.add_argument('--langversion',default='latest'); q.add_argument('--timeout',type=int,default=60); q.add_argument('--assumption',action='append',default=[])
    q=command('claims-index'); q.add_argument('entity_id'); q.add_argument('observation_ids',nargs='+',type=int); q.add_argument('--instruction-limit',type=int,default=1000); q.add_argument('--instruction-offset',type=int,default=0)
    q=command('call-claims-index'); q.add_argument('observation_id',type=int); q.add_argument('--offset',type=int,default=0); q.add_argument('--limit',type=int,default=500)
    q=command('call-associate'); q.add_argument('source_claim_id'); q.add_argument('native_claim_id'); q.add_argument('--reason',default='')
    command('serve')
    a=p.parse_args()
    if a.command=='serve':
        from .server import serve
        serve(a.workspace); return
    c=connect(a.workspace)
    try:
        if a.command=='source-tree':
            from .bridge.source_tree import import_tree
            result=import_tree(c,a.root,a.batch_size)
            print(json.dumps(result,ensure_ascii=True))
            if result['errors']: raise SystemExit(1)
            return
        if a.command=='roslyn-tree-check':
            from .check.roslyn_tree import check_tree
            print(json.dumps(check_tree(c,a.root,a.dotnet,a.references_dir,a.langversion,a.timeout,a.assembly,a.unsafe,a.extra_reference_dir)))
            return
        if a.command=='rewind-batch':
            from .bridge.rewind_batch import run
            print(json.dumps(run(c,a.game,a.binary,a.metadata,a.metadata_snapshot,a.dotnet,a.rewind,a.extractor,a.output,a.memory_mib,a.timeout,a.assembly,a.threads,a.recovery_window,a.recovery_chunk,a.il_extractor,a.classes,not a.reconstruct_state_machines,a.extra_reference_dir),ensure_ascii=False))
            return
        if a.command=='rewind-batch-status':
            from .query.rewind_batch import batch_status
            print(json.dumps(batch_status(c,a.metadata_snapshot,a.offset,a.limit,a.output),ensure_ascii=False))
            return
        if a.command=='rewind-log-index':
            from .bridge.rewind_logs import index_logs
            with c: result=index_logs(c,a.metadata_snapshot,a.output)
            print(json.dumps(result,ensure_ascii=False))
            if result['errors']: raise SystemExit(1)
            return
        if a.command=='elf-native-slices':
            from .bridge.elf_slices import import_elf_slices
            print(json.dumps(import_elf_slices(c,a.native_snapshot,a.binary,a.max_bytes,a.batch_size),ensure_ascii=False))
            return
        if a.command=='elf-slice-calls':
            from .merge.elf_calls import index_elf_calls
            print(json.dumps(index_elf_calls(c,a.slices_snapshot,a.batch_size),ensure_ascii=False))
            return
        with c:
            if a.command=='init': print('Workspace initialized:',a.workspace)
            elif a.command=='r2unity-classes':
                from .bridge.r2unity import import_classes
                print(json.dumps(import_classes(SQLiteEvidenceWriter(c),a.input,a.metadata,a.binary,a.version)))
            elif a.command=='metadata-method-index':
                from .merge.metadata_methods import index_methods
                print(json.dumps(index_methods(c,a.metadata_snapshot)))
            elif a.command=='verify-apk-inputs':
                from .bridge.apk_inputs import verify_apk
                print(json.dumps(verify_apk(c,a.apk,a.binary,a.metadata,a.abi)))
            elif a.command=='binary-artifact':
                from .bridge.binary_artifact import import_binary_artifact
                print(json.dumps(import_binary_artifact(c,a.input,a.role,a.chunk_size)))
            elif a.command=='source-type-candidates':
                from .merge.source_candidates import index_source_candidates
                print(json.dumps(index_source_candidates(c,a.metadata_snapshot,a.source_root)))
            elif a.command=='csharp-syntax-index':
                from .bridge.csharp_syntax import index_syntax
                print(json.dumps(index_syntax(c,a.source_root,a.dotnet,a.extractor,a.timeout)))
            elif a.command=='declaration-candidates':
                from .merge.declaration_candidates import index_declarations
                print(json.dumps(index_declarations(c,a.metadata_snapshot,a.syntax_snapshot)))
            elif a.command=='declaration-coverage':
                from .merge.declaration_candidates import coverage
                print(json.dumps(coverage(c,a.syntax_snapshot,a.metadata_snapshots),ensure_ascii=False))
            elif a.command=='native-candidates':
                from .bridge.native_candidates import import_native_candidates
                print(json.dumps(import_native_candidates(c,a.input,a.metadata_snapshot,a.metadata,a.binary,a.provenance)))
            elif a.command=='ghidra-page':
                from .bridge.ghidra_page import import_page
                print(json.dumps(import_page(c,a.input,a.binary,a.analysis_status)))
            elif a.command=='pe-native-body':
                from .bridge.pe_body import import_pe_body
                print(json.dumps(import_pe_body(c,a.native_snapshot,a.method_index,a.binary,a.address,a.preview_bytes,a.max_bytes)))
            elif a.command=='pe-field-layout':
                from .bridge.pe_field_layout import import_field_layout
                print(json.dumps(import_field_layout(c,a.metadata_snapshot,a.type_index,a.binary,a.registration_rva)))
            elif a.command=='pe-body-references':
                from .merge.pe_body_references import index_body_references
                print(json.dumps(index_body_references(c,a.body_observation_id,a.layout_observation_id)))
            elif a.command=='rewind-il-index':
                from .bridge.rewind_il import import_rewind_il
                print(json.dumps(import_rewind_il(c,a.run_snapshot,a.metadata,a.classes,a.dotnet,a.extractor,a.timeout),ensure_ascii=False))
            elif a.command=='native-load-compare-index':
                from .merge.load_compare_index import index_load_compare
                print(json.dumps(index_load_compare(c,a.observation_id,a.load_address,a.max_instructions)))
            elif a.command=='ghidra': print(ghidra_bridge.ghidra(SQLiteEvidenceWriter(c),a.input,a.address_offset,a.binary))
            elif a.command=='capstone': print(capstone_bridge.capstone(SQLiteEvidenceWriter(c),a.binary,a.address,a.size,a.range_source))
            elif a.command=='rewind':
                if SQLiteEvidenceReader(c).entity(a.entity_id) is None: raise ValueError('unknown entity')
                print(rewind_bridge.rewind(SQLiteEvidenceWriter(c),a.input,a.entity_id,a.method,a.version,a.binary,a.start_line,a.end_line))
            elif a.command=='csharp':
                if SQLiteEvidenceReader(c).entity(a.entity_id) is None: raise ValueError('unknown entity')
                print(csharp_bridge.csharp(SQLiteEvidenceWriter(c),a.input,a.entity_id,a.method,a.binary,a.role,a.label,a.start_line,a.end_line))
            elif a.command=='ilspy': print(importers.ilspy(c,a.input,a.entity_id,a.version,a.assembly,a.role))
            elif a.command=='compile-check': print(json.dumps(compile_check(SQLiteEvidenceReader(c),SQLiteEvidenceWriter(c),a.observation_id,a.dotnet,a.sdk_version,a.framework_ref_dir,a.reference,a.reference_dir,a.source,a.langversion,a.timeout,a.assumption),ensure_ascii=False))
            elif a.command=='call-associate': print(json.dumps(associate_call_claims(SQLiteEvidenceReader(c),SQLiteEvidenceWriter(c),a.source_claim_id,a.native_claim_id,a.reason),ensure_ascii=False))
            elif a.command=='call-claims-index': print(json.dumps(index_call_claims(SQLiteEvidenceReader(c),SQLiteEvidenceWriter(c),a.observation_id,a.offset,a.limit),ensure_ascii=False))
            elif a.command=='claims-index': print(json.dumps(index_instruction_claims(SQLiteEvidenceReader(c),SQLiteEvidenceWriter(c),a.entity_id,a.observation_ids,a.instruction_limit,a.instruction_offset),ensure_ascii=False))
            else: print(getattr(importers,a.command)(c,a.input))
    finally: c.close()
if __name__=='__main__': main()
