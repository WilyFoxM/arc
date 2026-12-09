"""Store the exact input bytes in bounded, content-addressed chunks."""
import base64
import hashlib
from pathlib import Path
from ..core import Entity, Observation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter


def import_binary_artifact(db, path, role, chunk_size=262144):
    if not isinstance(role,str) or not role or len(role)>100:
        raise ValueError('invalid artifact role')
    if type(chunk_size) is not int or not 4096<=chunk_size<=1048576:
        raise ValueError('invalid chunk size')
    path=Path(path).resolve(strict=True)
    if not path.is_file() or path.stat().st_size>512*1024*1024:
        raise ValueError('input must be a file no larger than 512 MiB')
    raw=path.read_bytes()
    if len(raw)>512*1024*1024: raise ValueError('input exceeds 512 MiB')
    sha=hashlib.sha256(raw).hexdigest()
    writer=SQLiteEvidenceWriter(db)
    options={'sha256':sha,'size':len(raw),'role':role,'chunk_size':chunk_size,'encoding':'base64','rule_version':1}
    sid=writer.snapshot(Snapshot('binary-artifact',path,options=options,input_sha256=sha,
        limitations=['Exact stored bytes identify the input, not its provenance, code boundaries or behavior.']))
    if writer.has_snapshot_data(sid):
        return {'snapshot_id':sid,'sha256':sha,'size':len(raw),'status':'already_imported'}
    eid='binary-artifact:'+sha
    writer.entity(Entity(eid,path.name,'binary_artifact',{'sha256':sha,'size':len(raw)}))
    count=0
    for offset in range(0,len(raw),chunk_size):
        chunk=raw[offset:offset+chunk_size]
        writer.observation(Observation(sid,eid,'binary_artifact_chunk',{'offset':offset,'size':len(chunk),
            'sha256':hashlib.sha256(chunk).hexdigest(),'encoding':'base64',
            'content':base64.b64encode(chunk).decode('ascii')},str(offset)))
        count+=1
    writer.observation(Observation(sid,eid,'binary_artifact_manifest',{'sha256':sha,'size':len(raw),
        'role':role,'chunk_size':chunk_size,'chunks':count},'manifest'))
    return {'snapshot_id':sid,'entity_id':eid,'sha256':sha,'size':len(raw),'chunks':count,'status':'imported'}
