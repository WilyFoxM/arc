"""Index all methods in a validated r2unity class snapshot, including methods without native candidates."""
import json
from ..core import Entity, Observation, Relation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter


def index_methods(db, metadata_snapshot):
    row=db.execute("select options from snapshots where id=? and source='r2unity-classes'",(metadata_snapshot,)).fetchone()
    if row is None: raise ValueError('unknown r2unity class snapshot')
    opts=json.loads(row['options']); metadata_sha=opts['metadata_sha256']; writer=SQLiteEvidenceWriter(db)
    sid=writer.snapshot(Snapshot('r2unity-method-index',None,options={'metadata_snapshot_id':metadata_snapshot,
        'metadata_sha256':metadata_sha,'binary_sha256':opts['binary_sha256'],'rule_version':1},
        limitations=['Methods and declaring types retain the original r2unity attribution and are not independently validated by this index.']))
    if writer.has_snapshot_data(sid): return {'snapshot_id':sid,'status':'already_indexed'}
    seen=set(); count=0
    for row in db.execute("select id,entity_id,data from observations where snapshot_id=? and kind='r2unity_class'",(metadata_snapshot,)):
        cls=json.loads(row['data'])
        for method in cls.get('methods',[]):
            idx=method.get('index')
            if type(idx) is not int or idx<0 or idx in seen: raise ValueError('invalid or duplicate method index')
            seen.add(idx); mid='r2unity-method:'+metadata_sha+':'+str(idx)
            writer.entity(Entity(mid,cls['name']+'.'+method['name'],'metadata_method',{'metadata_sha256':metadata_sha,'method_index':idx}))
            writer.observation(Observation(sid,mid,'r2unity_method',{'metadata_snapshot_id':metadata_snapshot,'declaring_type_id':row['entity_id'],
                'class_observation_id':row['id'],'method':method},'method_index:'+str(idx)))
            writer.relation(Relation(sid,row['entity_id'],mid,'declares_method',{'metadata_snapshot_id':metadata_snapshot},'method_index:'+str(idx)))
            count+=1
    if not count: raise ValueError('metadata snapshot contains no methods')
    return {'snapshot_id':sid,'status':'indexed','methods':count}
