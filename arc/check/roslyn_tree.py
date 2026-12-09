"""Compile complete imported C# assembly groups with Roslyn, preserving evidence and failures."""
import hashlib
import json
import re
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote, urlparse

from .roslyn import _run, _version_key
from ..core import Entity, Observation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter
from ..store import digest, snapshot_id


def check_tree(db, source_root, dotnet, references_dir, langversion='9', timeout=180, assembly=None, allow_unsafe=False, extra_reference_dirs=()):
    root=str(Path(source_root).resolve(strict=True))
    exe=Path(dotnet).resolve(strict=True); refdir=Path(references_dir).resolve(strict=True)
    if not exe.is_file() or not refdir.is_dir() or not 1<=timeout<=3600:
        raise ValueError('invalid compiler, reference directory or timeout')
    if not re.fullmatch(r'(?:latest|latestmajor|preview|default|\d+(?:\.\d+)?)',langversion):
        raise ValueError('invalid C# language version')
    sdks=[p for p in (exe.parent/'sdk').iterdir() if p.is_dir() and _version_key(p.name)]
    if not sdks: raise ValueError('no .NET SDK found')
    sdk=max(sdks,key=lambda p:_version_key(p.name)); csc=sdk/'Roslyn'/'bincore'/'csc.dll'
    packroot=exe.parent/'packs'/'Microsoft.NETCore.App.Ref'
    packs=[p for p in packroot.iterdir() if p.is_dir() and _version_key(p.name) and _version_key(p.name)[0]==_version_key(sdk.name)[0]]
    if not csc.is_file() or not packs: raise ValueError('Roslyn or matching framework reference pack missing')
    framework_dirs=[p for p in (max(packs,key=lambda p:_version_key(p.name))/'ref').iterdir() if p.is_dir()]
    if len(framework_dirs)!=1: raise ValueError('ambiguous framework reference pack')
    framework=sorted(framework_dirs[0].glob('*.dll')); names={p.name.casefold() for p in framework}
    refs={str(p.resolve()):digest(p) for p in framework}; selected_names=set(names)
    for directory in [*(Path(p).resolve(strict=True) for p in extra_reference_dirs),refdir]:
        if not directory.is_dir(): raise ValueError('reference directory does not exist: '+str(directory))
        for path in sorted(directory.glob('*.dll')):
            if path.name.casefold() not in selected_names:
                refs[str(path.resolve())]=digest(path); selected_names.add(path.name.casefold())
    version=_run([str(exe),str(csc),'-version'],30)
    if version.returncode: raise ValueError('could not identify Roslyn')
    rows=db.execute('''SELECT o.id,o.entity_id,o.data,e.metadata FROM observations o JOIN entities e ON e.id=o.entity_id
        WHERE o.kind='csharp_file' AND e.kind='source_file' AND json_extract(e.metadata,'$.root')=?
        AND o.id=(SELECT max(x.id) FROM observations x WHERE x.entity_id=o.entity_id AND x.kind='csharp_file') ORDER BY o.id''',(root,)).fetchall()
    groups=defaultdict(list)
    for row in rows:
        rel=json.loads(row['metadata'])['relative_path']; parts=Path(rel).parts
        if len(parts)<2: continue
        groups[parts[0]].append(row)
    if assembly is not None: groups={k:v for k,v in groups.items() if k==assembly}
    if not groups: raise ValueError('no imported assembly source groups')
    writer=SQLiteEvidenceWriter(db); totals=Counter(); reused=0; checks=[]
    for group,items in sorted(groups.items()):
        chosen={p:h for p,h in refs.items() if Path(p).name.casefold()!=(group+'.dll').casefold()}
        settings={'source_root':root,'assembly':group,'source_observation_ids':[r['id'] for r in items],
                  'compiler_sha256':digest(csc),'sdk_version':sdk.name,'references':chosen,
                  'language_version':langversion,'allow_unsafe':bool(allow_unsafe),'timeout_seconds':timeout,'checker_version':2,
                  'extra_reference_dirs':[str(Path(p).resolve()) for p in extra_reference_dirs]}
        limitations=['Compilation of Rewind source with supplied reference assemblies is not a Unity build or evidence of equivalent behavior.',
                     'Recovered references and .NET framework references may not match the game or Unity project.']
        sid=snapshot_id('roslyn-assembly-check',version=version.stdout.strip(),options=settings,limitations=limitations)
        existing=db.execute("select data from observations where snapshot_id=? and kind='assembly_compile_check' limit 1",(sid,)).fetchone()
        if existing:
            previous=json.loads(existing['data'])['result']; totals[previous]+=1; reused+=1
            checks.append({'assembly':group,'snapshot_id':sid,'result':previous,'reused':True}); continue
        with tempfile.TemporaryDirectory(prefix='arc-assembly-') as tmp:
            tmp=Path(tmp); source_paths=[]; path_ids={}
            for i,row in enumerate(items):
                path=tmp/f'{i}.cs'; path.write_text(json.loads(row['data'])['text'],encoding='utf-8',newline='')
                source_paths.append(path); path_ids[str(path.resolve()).casefold()]=row['id']
            output=tmp/'result.dll'; sarif=tmp/'diagnostics.sarif'
            args=['-nologo','-nostdlib+','-target:library','-utf8output','-preferreduilang:en-US',
                  '-langversion:'+langversion,'-out:'+str(output),'-errorlog:'+str(sarif)+',version=2.1']
            if allow_unsafe: args.append('-unsafe+')
            args.extend('-reference:'+p for p in chosen); args.extend(str(p) for p in source_paths)
            rsp=tmp/'compiler.rsp'; rsp.write_text('\n'.join(subprocess.list2cmdline([a]) for a in args),encoding='utf-8')
            try:
                proc=_run([str(exe),str(csc),'-noconfig','@'+str(rsp)],timeout)
                code=proc.returncode; stdout=proc.stdout; stderr=proc.stderr
                result='compiled' if code==0 and output.is_file() else 'compiler_failed'
            except subprocess.TimeoutExpired as ex:
                code=None; stdout=ex.stdout or b''; stderr=ex.stderr or b''; result='timed_out'
                if isinstance(stdout,bytes): stdout=stdout.decode('utf-8','replace')
                if isinstance(stderr,bytes): stderr=stderr.decode('utf-8','replace')
            log=None
            if sarif.is_file():
                try: log=json.loads(sarif.read_text(encoding='utf-8-sig'))
                except (OSError,ValueError): pass
            if result!='timed_out' and log is None: result='tool_failed'
            diagnostics=[]
            if log:
                for run in log.get('runs',[]):
                    for d in run.get('results',[]):
                        for loc in d.get('locations',[]):
                            artifact=loc.get('physicalLocation',{}).get('artifactLocation',{})
                            uri=artifact.get('uri',''); parsed=urlparse(uri)
                            path=unquote(parsed.path).lstrip('/') if parsed.scheme=='file' and re.match(r'^/[A-Za-z]:',parsed.path) else unquote(parsed.path)
                            ident=path_ids.get(str(Path(path).resolve()).casefold()) if parsed.scheme=='file' else None
                            if ident: artifact['uri']='arc-observation:'+str(ident)
                        diagnostics.append(d)
            if result=='compiler_failed' and not any(d.get('level')=='error' for d in diagnostics): result='tool_failed'
            if any(digest(Path(path))!=sha for path,sha in chosen.items()): raise ValueError('reference changed during compilation')
            counts=Counter(d.get('level','unknown') for d in diagnostics)
            data={'result':result,'source_observation_ids':[r['id'] for r in items], 'assembly':group,
                  'returncode':code,'diagnostics':diagnostics,'diagnostic_counts':dict(counts),
                  'stdout':stdout[:100000],'stderr':stderr[:100000],
                  'output_truncated':len(stdout)>100000 or len(stderr)>100000,
                  'notice':'Compilation applies to this source group and reference set only; it does not validate game behavior.'}
        sid=writer.snapshot(Snapshot('roslyn-assembly-check',None,version=version.stdout.strip(),options=settings,limitations=limitations))
        existing=db.execute("select data from observations where snapshot_id=? and kind='assembly_compile_check' limit 1",(sid,)).fetchone()
        if existing:
            previous=json.loads(existing['data'])['result']; totals[previous]+=1; reused+=1
            checks.append({'assembly':group,'snapshot_id':sid,'result':previous,'reused':True}); continue
        eid='csharp-assembly:'+hashlib.sha256((root+'\0'+group).encode()).hexdigest()
        writer.entity(Entity(eid,group,'csharp_assembly',{'root':root,'assembly':group}))
        writer.observation(Observation(sid,eid,'assembly_compile_check',data,group))
        db.commit(); totals[result]+=1; checks.append({'assembly':group,'snapshot_id':sid,'result':result,'reused':False})
        print(json.dumps({'assembly':group,'result':result,'files':len(items),'diagnostic_counts':dict(counts),'snapshot_id':sid}),flush=True)
    return {'groups':len(groups),'results':dict(totals),'reused':reused,'checks':checks,'source_root':root}
