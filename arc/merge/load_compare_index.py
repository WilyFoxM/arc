"""Persist a matched load/compare hypothesis with immutable observation provenance."""
from ..core import Observation, Snapshot
from ..core.sqlite import SQLiteEvidenceReader, SQLiteEvidenceWriter
from .load_compare import load_compare_return


def index_load_compare(db, observation_id, load_address, max_instructions=16):
    result=load_compare_return(SQLiteEvidenceReader(db),observation_id,load_address,max_instructions)
    if result['status']!='matched': return {'status':'not_matched','result':result}
    settings={'source_observation_id':observation_id,'source_snapshot_id':result['snapshot_id'],
              'binary_sha256':result['binary_sha256'],'load_address':result['load_address'],
              'max_instructions':max_instructions,'rule':result['rule']}
    writer=SQLiteEvidenceWriter(db)
    sid=writer.snapshot(Snapshot('aarch64-load-compare',None,options=settings,
        limitations=[result['notice'],'This hypothesis does not establish field identity, argument usage, source equivalence, or exception behavior.']))
    if writer.has_snapshot_data(sid): return {'status':'already_indexed','snapshot_id':sid,'result':result}
    writer.observation(Observation(sid,result['entity_id'],'native_load_compare_candidate',result,result['load_address']))
    return {'status':'indexed','snapshot_id':sid,'result':result}
