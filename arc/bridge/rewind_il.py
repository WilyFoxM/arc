"""Index recovered managed IL as source-attributed, unverified lifting candidates."""
import hashlib
import json
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from .il2cpp_scan import metadata_index
from ..core import Entity, Observation, Relation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter
from ..store import digest, snapshot_id


def import_rewind_il(db, run_snapshot, metadata, classes_path, dotnet, extractor, timeout=600):
    row=db.execute("select options from snapshots where id=? and source='rewind-assembly-run'",(run_snapshot,)).fetchone()
    run=db.execute("select data from observations where snapshot_id=? and kind='rewind_assembly_run'",(run_snapshot,)).fetchone()
    if row is None or run is None: raise ValueError('unknown completed Rewind run')
    options=json.loads(row['options']); record=json.loads(run['data'])
    if record.get('status')!='completed': raise ValueError('Rewind run did not produce source')
    meta=Path(metadata).resolve(strict=True); classes_file=Path(classes_path).resolve(strict=True)
    exe=Path(dotnet).resolve(strict=True); helper=Path(extractor).resolve(strict=True)
    cecil=helper.parent/'Mono.Cecil.dll'; assembly=Path(record['output'])/'assemblies'/(options['assembly']+'.dll')
    report=Path(record['output'])/'recovery-report.tsv'
    if not helper.is_file() or not cecil.is_file() or not assembly.is_file() or not report.is_file() or not 1<=timeout<=3600:
        raise ValueError('extractor, assembly, recovery report or timeout invalid')
    source=db.execute("select options,input_sha256 from snapshots where id=? and source='r2unity-classes'",(options['metadata_snapshot_id'],)).fetchone()
    if source is None or digest(meta)!=options['metadata_sha256'] or digest(classes_file)!=source['input_sha256']:
        raise ValueError('metadata or class export does not match source snapshots')
    if json.loads(source['options']).get('binary_sha256')!=options['binary_sha256']: raise ValueError('binary attribution mismatch')
    classes=json.loads(classes_file.read_text(encoding='utf-8-sig')); _,modules=metadata_index(meta.read_bytes(),classes)
    module=next((m for m in modules if m['name'].removesuffix('.dll')==options['assembly']),None)
    if module is None: raise ValueError('assembly absent from raw metadata')
    byindex={m['index']:m for cls in classes['classes'] for m in cls['methods']}
    candidates=defaultdict(list); short_candidates=defaultdict(list)
    for m in module['methods']:
        type_name,name=m['name'].rsplit('::',1); md=byindex[m['index']]
        candidates[(type_name,name,md.get('parameter_count'))].append(m)
        short_candidates[(type_name.rsplit('.',1)[-1],name,md.get('parameter_count'))].append(m)
    sha=digest(assembly); report_sha=digest(report)
    settings={'rewind_run_snapshot_id':run_snapshot,'assembly':options['assembly'],'assembly_sha256':sha,
              'binary_sha256':options['binary_sha256'],'metadata_snapshot_id':options['metadata_snapshot_id'],
              'metadata_sha256':options['metadata_sha256'],'extractor_sha256':digest(helper),'cecil_sha256':digest(cecil),
              'recovery_report_sha256':report_sha,'rule_version':2}
    writer=SQLiteEvidenceWriter(db)
    limitations=[
        'Rebuilt managed IL is emitted by Rewind from native analysis; it is not original game IL or independently validated semantics.',
        'Metadata associations use assembly, qualified type, method name and parameter count; overloads and generic identities may be ambiguous.',
        'Recovery markers and tool failures are not equivalent to a compilation or behavioral check.']
    sid=snapshot_id('rewind-il',sha=sha,options=settings,limitations=limitations)
    if writer.has_snapshot_data(sid): return {'snapshot_id':sid,'status':'already_indexed'}
    with tempfile.TemporaryFile(mode='w+b') as out:
        proc=subprocess.run([str(exe),str(helper),str(assembly)],stdout=out,stderr=subprocess.PIPE,timeout=timeout,shell=False)
        if proc.returncode: raise ValueError('IL extractor failed: '+proc.stderr.decode('utf-8','replace')[:2000])
        if digest(assembly)!=sha or digest(report)!=report_sha: raise ValueError('Rewind output changed during extraction')
        out.seek(0); lines=out.read().decode('utf-8-sig').splitlines()
    entries=[]; counts=Counter(); names=Counter()
    for line in lines:
        item=json.loads(line)
        if item.get('assembly')!=options['assembly']: raise ValueError('extractor assembly mismatch')
        if 'error' in item: counts['extractor_errors']+=1
        else:
            if not isinstance(item.get('instructions'),(list,type(None))): raise ValueError('invalid IL instructions')
            counts['with_body' if item.get('has_body') else 'without_body']+=1
        key=(item.get('declaring_type'),item.get('name'),item.get('parameter_count')); names[key]+=1
        entries.append((key,item))
    gaps=defaultdict(list)
    for line in report.read_text(encoding='utf-8-sig').splitlines():
        parts=line.split('\t',2)
        if len(parts)>=2: gaps[parts[1]].append({'kind':parts[0],'details':parts[2] if len(parts)>2 else ''})
    sid=writer.snapshot(Snapshot('rewind-il',assembly,options=settings,input_sha256=sha,limitations=limitations))
    if writer.has_snapshot_data(sid): return {'snapshot_id':sid,'status':'already_indexed'}
    for key,item in entries:
        token=item.get('rebuilt_token'); ident=hashlib.sha256((sha+'\0'+str(token)).encode()).hexdigest()
        il_id='rewind-il-method:'+ident; writer.entity(Entity(il_id,str(key[0])+'::'+str(key[1]),'rewind_il_method',
            {'assembly':options['assembly'],'assembly_sha256':sha,'rebuilt_token':token}))
        matches=candidates.get(key,[]); match_rule='assembly_qualified_type_name_method_name_parameter_count'
        if not matches and isinstance(key[0],str):
            matches=short_candidates.get((key[0].rsplit('.',1)[-1],key[1],key[2]),[])
            match_rule='assembly_short_type_name_method_name_parameter_count_declaring_type_unresolved'
        report_key=str(key[0]).replace('.','/')+'::'+str(key[1])
        relevant=gaps.get(str(key[0])+'::'+str(key[1]),[]) or gaps.get(report_key,[])
        item.update({'recovery_report_matches':relevant[:20],'recovery_report_match_count':len(relevant),
                     'recovery_report_scope':'name_only_may_include_other_overloads',
                     'identity_status':'unverified','metadata_candidate_count':len(matches),'match_rule':match_rule,
                     'notice':'Rewind-emitted IL is a candidate, not original IL or verified behavior.'})
        writer.observation(Observation(sid,il_id,'rewind_il_method',item,str(token)))
        if matches: counts['il_methods_with_metadata_candidates']+=1
        if matches and match_rule.endswith('declaring_type_unresolved'): counts['short_type_candidates']+=1
        if len(matches)>1 or (matches and names[key]>1): counts['ambiguous_il_methods']+=1
        for m in matches:
            mid='r2unity-method:'+options['metadata_sha256']+':'+str(m['index'])
            writer.entity(Entity(mid,m['name'].replace('::','.'),'metadata_method',{'metadata_sha256':options['metadata_sha256'],'method_index':m['index']}))
            writer.relation(Relation(sid,mid,il_id,'candidate_lifted_method',{'metadata_method_index':m['index'],
                'metadata_snapshot_id':options['metadata_snapshot_id'],'binary_sha256':options['binary_sha256'],
                'match_rule':match_rule,'metadata_candidates':len(matches),
                'rebuilt_candidates':names[key],'identity_status':'unverified'},str(token)))
            counts['candidate_relations']+=1
    summary={'snapshot_id':sid,'assembly':options['assembly'],'rewind_run_snapshot_id':run_snapshot,'methods':len(entries),'counts':dict(counts),
             'notice':'Candidates and Rewind recovery markers do not establish original method identity or behavioral correctness.'}
    writer.observation(Observation(sid,None,'rewind_il_summary',summary))
    return {**summary,'status':'indexed'}
