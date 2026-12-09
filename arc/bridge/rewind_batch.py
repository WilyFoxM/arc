"""Run Rewind in bounded assembly shards and index each completed shard."""
import ctypes
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from .source_tree import import_tree
from .csharp_syntax import index_syntax
from ..check.roslyn_tree import check_tree
from ..core import Observation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter
from ..merge.declaration_candidates import index_declarations
from ..store import digest


def _memory(pid):
    if os.name!='nt': return None
    class Counters(ctypes.Structure):
        _fields_=[('cb',ctypes.c_ulong),('PageFaultCount',ctypes.c_ulong),('PeakWorkingSetSize',ctypes.c_size_t),
                  ('WorkingSetSize',ctypes.c_size_t),('QuotaPeakPagedPoolUsage',ctypes.c_size_t),('QuotaPagedPoolUsage',ctypes.c_size_t),
                  ('QuotaPeakNonPagedPoolUsage',ctypes.c_size_t),('QuotaNonPagedPoolUsage',ctypes.c_size_t),('PagefileUsage',ctypes.c_size_t),('PeakPagefileUsage',ctypes.c_size_t)]
    kernel=ctypes.WinDLL('kernel32',use_last_error=True); psapi=ctypes.WinDLL('psapi',use_last_error=True)
    kernel.OpenProcess.argtypes=[ctypes.c_ulong,ctypes.c_int,ctypes.c_ulong]; kernel.OpenProcess.restype=ctypes.c_void_p
    kernel.CloseHandle.argtypes=[ctypes.c_void_p]; psapi.GetProcessMemoryInfo.argtypes=[ctypes.c_void_p,ctypes.POINTER(Counters),ctypes.c_ulong]
    h=kernel.OpenProcess(0x1000|0x10,False,pid)
    if not h: return None
    try:
        c=Counters(); c.cb=ctypes.sizeof(c)
        return c.WorkingSetSize if psapi.GetProcessMemoryInfo(h,ctypes.byref(c),c.cb) else None
    finally: kernel.CloseHandle(h)


def run(db, game, binary, metadata, metadata_snapshot, dotnet, rewind, extractor, output, memory_mib=8192, timeout=1800, assembly=None, threads=2, recovery_window=4096, recovery_chunk=128, il_extractor=None, classes_path=None, state_machines=True, extra_reference_dirs=()):
    game=Path(game).resolve(strict=True); binary=Path(binary).resolve(strict=True); metadata=Path(metadata).resolve(strict=True)
    exe=Path(dotnet).resolve(strict=True); rewind=Path(rewind).resolve(strict=True); extractor=Path(extractor).resolve(strict=True)
    output=Path(output).resolve(); output.mkdir(parents=True,exist_ok=True)
    if bool(il_extractor)!=bool(classes_path): raise ValueError('IL extractor and class export must be provided together')
    if not 512<=memory_mib<=65536 or not 30<=timeout<=86400: raise ValueError('invalid resource limits')
    if not 1<=threads<=32 or not 1<=recovery_window<=65536 or not 1<=recovery_chunk<=4096: raise ValueError('invalid Rewind parallelism settings')
    snap=db.execute("select options from snapshots where id=? and source='r2unity-classes'",(metadata_snapshot,)).fetchone()
    if snap is None: raise ValueError('unknown metadata snapshot')
    opts=json.loads(snap['options']); binary_hash=digest(binary); metadata_hash=digest(metadata)
    if opts.get('binary_sha256')!=binary_hash or opts.get('metadata_sha256')!=metadata_hash: raise ValueError('input hashes do not match metadata snapshot')
    info=subprocess.run([str(exe),str(rewind),'info',str(game),'--binary',str(binary),'--metadata',str(metadata)],
        cwd=str(rewind.parent),capture_output=True,encoding='utf-8',errors='replace',timeout=120)
    if info.returncode: raise ValueError('Rewind info failed: '+info.stderr[-2000:])
    names=[]; sizes={}; in_list=False
    for line in info.stdout.splitlines():
        if line.strip()=='assemblies:': in_list=True; continue
        m=re.match(r'^\s{2}(.+?)\s+(\d+) types\s*$',line) if in_list else None
        if m:
            name=m.group(1).strip(); names.append(name); sizes[name]=int(m.group(2))
    if not names or len(set(names))!=len(names): raise ValueError('could not unambiguously enumerate assemblies')
    if assembly:
        if assembly not in names: raise ValueError('assembly missing from Rewind info')
        names=[assembly]
    else: names.sort(key=lambda name:(name!='Assembly-CSharp',sizes[name],name))
    # Fingerprint all adjacent Rewind binaries and signatures, not just the executable launcher.
    dependencies=sorted([p for p in rewind.parent.glob('*.dll') if p.is_file()]+list((rewind.parent/'signatures').glob('*.sig')))
    tool_hashes={str(p):digest(p) for p in dependencies}; tool_hashes[str(rewind)]=digest(rewind)
    results=[]
    for name in names:
        if shutil.disk_usage(output).free < 4*1024**3: raise ValueError('less than 4 GiB free; batch stopped')
        key=hashlib.sha256(name.encode()).hexdigest()[:16]; base=output/key; base.mkdir(exist_ok=True)
        settings={'assembly':name,'binary_sha256':binary_hash,'metadata_sha256':metadata_hash,'metadata_snapshot_id':metadata_snapshot,
                  'tool_hashes':tool_hashes,'threads':threads,'recovery_window':recovery_window,'recovery_chunk':recovery_chunk,
                  'language_version':'9','state_machines':state_machines,'sanitize_names':True,
                  'memory_mib':memory_mib,'timeout_seconds':timeout,'game_path':str(game)}
        config_id=hashlib.sha256(json.dumps(settings,sort_keys=True).encode()).hexdigest()
        runfile=base/'run.json'; saved=json.loads(runfile.read_text(encoding='utf-8')) if runfile.exists() else None
        if saved and saved.get('config_id')==config_id and (saved.get('status')=='completed_no_source' or
            (saved.get('status')=='completed' and (Path(saved['output'])/'src'/name).is_dir())):
            record=saved; sid=record['snapshot_id']
        else:
            attempt_id=str(time.time_ns()); folder=base/('attempt-'+attempt_id); folder.mkdir()
            sid=SQLiteEvidenceWriter(db).snapshot(Snapshot('rewind-assembly-run',None,options={**settings,'attempt_id':attempt_id},
              limitations=['Rewind recovery claims and method associations are tool interpretations, not behavioral proof.',
                           'Resource-limited shards may fail; results do not imply whole-game completeness.']))
            args=[str(exe),str(rewind),'decompile',str(game),'--binary',str(binary),'--metadata',str(metadata),
                  '--out',str(folder),'--assembly',name,'--csharp','9','--sanitize-names','--threads',str(threads)]
            if state_machines: args.append('--state-machines')
            start=time.monotonic(); reason=None; peak=0
            with (folder/'rewind.log').open('w',encoding='utf-8') as log:
                env={**os.environ,'REWIND_RECOVERY_WINDOW':str(recovery_window),'REWIND_RECOVERY_CHUNK':str(recovery_chunk)}
                proc=subprocess.Popen(args,cwd=str(rewind.parent),stdout=log,stderr=subprocess.STDOUT,env=env)
                while proc.poll() is None:
                    used=_memory(proc.pid)
                    if used is not None: peak=max(peak,used)
                    if used is not None and used>memory_mib*1024*1024: reason='memory_limit'; proc.kill(); break
                    if time.monotonic()-start>timeout: reason='timed_out'; proc.kill(); break
                    time.sleep(1)
                code=proc.wait()
            if reason: status=reason
            elif code!=0: status='failed'
            else: status='completed' if (folder/'src'/name).is_dir() else 'completed_no_source'
            record={'snapshot_id':sid,'config_id':config_id,'assembly':name,'status':status,'exit_code':code,'peak_working_set_bytes':peak,
                    'elapsed_seconds':round(time.monotonic()-start,1),'output':str(folder),'log':str(folder/'rewind.log')}
            runfile.write_text(json.dumps(record,ensure_ascii=False,indent=2),encoding='utf-8')
        writer=SQLiteEvidenceWriter(db)
        if not writer.has_snapshot_data(sid): writer.observation(Observation(sid,None,'rewind_assembly_run',record,name))
        db.commit()
        if record['status']=='completed':
            record.pop('index_error',None); record.pop('il_index_error',None)
            shard=Path(record['output']); root=shard/'src'
            try:
                imported=import_tree(db,root)
                if imported['errors'] or imported['skipped_links']: raise ValueError('source import incomplete: '+str(imported))
                syntax=index_syntax(db,root,exe,extractor)
                with db: candidates=index_declarations(db,metadata_snapshot,syntax['snapshot_id'])
                compiled=check_tree(db,root,exe,shard/'assemblies',assembly=name,allow_unsafe=True)
                record={**record,'syntax_snapshot_id':syntax['snapshot_id'],'declaration_snapshot_id':candidates['snapshot_id'],'compile':compiled}
                if extra_reference_dirs:
                    record['compile_with_extra_references']=check_tree(db,root,exe,shard/'assemblies',assembly=name,allow_unsafe=True,extra_reference_dirs=extra_reference_dirs)
            except Exception as exc:
                db.rollback(); record={**record,'index_error':str(exc)}
            if il_extractor:
                try:
                    from .rewind_il import import_rewind_il
                    with db: il=import_rewind_il(db,sid,metadata,classes_path,exe,il_extractor)
                    record={**record,'il_snapshot_id':il['snapshot_id'],'il_status':il['status']}
                except Exception as exc:
                    db.rollback(); record={**record,'il_index_error':str(exc)}
        index_settings={'run_snapshot_id':sid,'syntax_snapshot_id':record.get('syntax_snapshot_id'),
                        'declaration_snapshot_id':record.get('declaration_snapshot_id'),
                        'compile':record.get('compile'),'compile_with_extra_references':record.get('compile_with_extra_references'),'index_error':record.get('index_error'),
                        'il_snapshot_id':record.get('il_snapshot_id'),'il_index_error':record.get('il_index_error')}
        index_sid=writer.snapshot(Snapshot('rewind-assembly-index',None,options=index_settings,
            limitations=['Indexing and compilation report only the specific shard, options and reference set.']))
        if not writer.has_snapshot_data(index_sid):
            writer.observation(Observation(index_sid,None,'rewind_assembly_index',record,name))
        db.commit()
        runfile.write_text(json.dumps(record,ensure_ascii=False,indent=2),encoding='utf-8')
        results.append(record)
        print(json.dumps(record,ensure_ascii=False),flush=True)
    return {'assemblies':len(names),'results':results,'notice':'Per-assembly failure and source matching limitations are preserved; completed is not behavioral verification.'}
