"""Offline Roslyn compilation of a selected source observation."""
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from ..core import Observation, Snapshot
from ..store import digest


def _version_key(value):
    if not re.fullmatch(r'\d+(?:\.\d+){1,3}',value): return ()
    return tuple(map(int,value.split('.')))


def _run(args, timeout):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          encoding='utf-8', errors='replace', timeout=timeout, shell=False)


def compile_check(reader, writer, observation_id, dotnet='dotnet', sdk_version='',
                  framework_ref_dir='', references=(), reference_dirs=(), extra_sources=(),
                  langversion='latest', timeout=60, assumptions=()):
    """Compile an immutable imported source and attach diagnostics to its entity."""
    row=reader.observation(observation_id)
    if row is None or row.get('entity_id') is None: raise ValueError('observation with entity required')
    if row['kind'] in ('rewind_csharp','csharp_source'): source=row['data'].get('source')
    elif row['kind']=='ilspy_text': source=row['data']
    else: raise ValueError('compile check supports imported C# or ILSpy text observations')
    if not isinstance(source,str): raise ValueError('source text is unavailable')
    if isinstance(assumptions, str) or len(assumptions)>32 or any(not isinstance(item,str) or not item.strip() or len(item)>1000 for item in assumptions):
        raise ValueError('assumptions must contain at most 32 non-empty strings of at most 1000 characters')
    assumptions=list(assumptions)
    if type(timeout) is not int or not 1<=timeout<=600: raise ValueError('timeout must be 1..600 seconds')
    if not re.fullmatch(r'(?:latest|latestmajor|preview|default|\d+(?:\.\d+)?)',langversion): raise ValueError('invalid C# language version')
    exe=shutil.which(dotnet) or (str(Path(dotnet).resolve()) if Path(dotnet).is_file() else None)
    if not exe: raise ValueError('dotnet executable not found; supply --dotnet')
    exe=Path(exe).resolve(); root=exe.parent
    available=[p for p in (root/'sdk').iterdir() if p.is_dir() and _version_key(p.name)] if (root/'sdk').is_dir() else []
    if sdk_version:
        if not _version_key(sdk_version): raise ValueError('invalid SDK version')
        sdk=root/'sdk'/sdk_version
    elif available: sdk=max(available,key=lambda p:_version_key(p.name))
    else: raise ValueError('no installed .NET SDK found next to dotnet')
    csc=sdk/'Roslyn'/'bincore'/'csc.dll'
    if not csc.is_file(): raise ValueError('Roslyn csc.dll not found in selected SDK')
    if framework_ref_dir:
        framework=Path(framework_ref_dir).resolve()
    else:
        packroot=root/'packs'/'Microsoft.NETCore.App.Ref'
        packs=[p for p in packroot.iterdir() if p.is_dir() and _version_key(p.name) and _version_key(p.name)[0]==_version_key(sdk.name)[0]] if packroot.is_dir() else []
        if not packs: raise ValueError('no matching .NET reference pack; supply --framework-ref-dir')
        pack=max(packs,key=lambda p:_version_key(p.name)); refroot=pack/'ref'
        candidates=sorted(p for p in refroot.iterdir() if p.is_dir()) if refroot.is_dir() else []
        if len(candidates)!=1: raise ValueError('reference pack target is ambiguous; supply --framework-ref-dir')
        framework=candidates[0]
    if not framework.is_dir(): raise ValueError('framework reference directory does not exist')
    paths=list(framework.glob('*.dll'))+[Path(p).resolve() for p in references]
    for directory in reference_dirs:
        path=Path(directory).resolve()
        if not path.is_dir(): raise ValueError('reference directory does not exist: '+str(path))
        paths.extend(path.glob('*.dll'))
    paths=sorted(set(p.resolve() for p in paths),key=lambda p:str(p).casefold())
    if not paths or any(not p.is_file() for p in paths): raise ValueError('reference assembly missing')
    extras=[Path(p).resolve() for p in extra_sources]
    if any(not p.is_file() or p.suffix.lower()!='.cs' for p in extras): raise ValueError('extra source must be an existing .cs file')
    inputs=[{'path':str(p),'sha256':digest(p)} for p in paths]
    source_inputs=[{'path':str(p),'sha256':digest(p)} for p in extras]
    source_hash=hashlib.sha256(source.encode('utf-8')).hexdigest()
    compiler_version=_run([str(exe),str(csc),'-version'],min(timeout,30))
    if compiler_version.returncode: raise ValueError('cannot identify Roslyn compiler: '+compiler_version.stderr[:1000])
    version=compiler_version.stdout.strip()
    settings={'source_observation_id':observation_id,'source_snapshot_id':row['snapshot_id'],
              'source_text_sha256':source_hash,'sdk_version':sdk.name,'compiler_sha256':digest(csc),
              'dotnet_path':str(exe),'framework_ref_dir':str(framework),'references':inputs,
              'extra_sources':source_inputs,'language_version':langversion,'target':'library',
              'timeout_seconds':timeout,'checker_version':1,'assumptions':assumptions}
    with tempfile.TemporaryDirectory(prefix='arc-compile-') as tmp:
        temp=Path(tmp); original=temp/'observation.cs'; original.write_text(source,encoding='utf-8',newline='')
        output=temp/'result.dll'; sarif=temp/'diagnostics.sarif'
        # argv is passed directly, with no shell or build project; no code generators or analyzers.
        args=[str(exe),str(csc),'-nologo','-noconfig','-nostdlib+','-target:library',
              '-utf8output','-preferreduilang:en-US','-langversion:'+langversion,
              '-out:'+str(output),'-errorlog:'+str(sarif)+',version=2.1']
        args.extend('-reference:'+str(p) for p in paths); args.append(str(original)); args.extend(str(p) for p in extras)
        # Avoid Windows command-line length limits for projects with many references.
        response=temp/'compiler.rsp'
        response.write_text('\n'.join(subprocess.list2cmdline([arg]) for arg in args[4:]),encoding='utf-8')
        args=args[:4]+['@'+str(response)]
        try:
            process=_run(args,timeout); returncode=process.returncode; stdout=process.stdout; stderr=process.stderr
            result='compiled' if returncode==0 and output.is_file() else 'compiler_failed'
        except subprocess.TimeoutExpired as exc:
            returncode=None; stdout=(exc.stdout or b''); stderr=(exc.stderr or b'')
            if isinstance(stdout,bytes): stdout=stdout.decode('utf-8','replace')
            if isinstance(stderr,bytes): stderr=stderr.decode('utf-8','replace')
            result='timed_out'
        log=None
        if sarif.is_file():
            try: log=json.loads(sarif.read_text(encoding='utf-8-sig'))
            except (ValueError,OSError): pass
        if result!='timed_out' and log is None: result='tool_failed'
        if any(digest(Path(item['path']))!=item['sha256'] for item in inputs+source_inputs):
            raise ValueError('input changed during compilation; result discarded')
        diagnostics=[]
        if log:
            for run in log.get('runs',[]):
                for item in run.get('results',[]):
                    for location in item.get('locations',[]):
                        artifact=location.get('physicalLocation',{}).get('artifactLocation',{})
                        if artifact.get('uri','').endswith('/observation.cs'):
                            artifact['uri']='arc-observation:'+str(observation_id)
                    diagnostics.append(item)
        if result=='compiler_failed' and not any(item.get('level')=='error' for item in diagnostics):
            result='tool_failed'
        data={'result':result,'source_observation_id':observation_id,'source_text_sha256':source_hash,
              'returncode':returncode,'diagnostics':diagnostics,'diagnostic_format':'SARIF 2.1.0 results',
              'stdout':stdout[:100000], 'stderr':stderr[:100000],
              'output_truncated':len(stdout)>100000 or len(stderr)>100000,'assumptions':assumptions,
              'notice':'Compilation checks this source and reference set only; it does not prove runtime correctness, behavioral equivalence, Unity compatibility or source attribution.'}
    settings['result']=result
    settings['diagnostics_sha256']=hashlib.sha256(json.dumps(diagnostics,sort_keys=True,ensure_ascii=False).encode('utf-8')).hexdigest()
    sid=writer.snapshot(Snapshot('roslyn-compile',None,version=version,options=settings,
                                 limitations=[data['notice'],'No analyzers, source generators, project build steps or runtime execution are performed.']))
    if not writer.has_snapshot_data(sid):
        writer.observation(Observation(sid,row['entity_id'],'compile_check',data,'observation:'+str(observation_id)))
    return {'snapshot_id':sid,'result':result,'diagnostic_count':len(diagnostics),'returncode':returncode}
