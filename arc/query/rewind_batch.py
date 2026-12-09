"""Read completed Rewind shard records without guessing unstarted work."""
import json
from collections import Counter
from pathlib import Path


def batch_status(db, metadata_snapshot, offset=0, limit=25, output=None):
    if type(offset) is not int or offset<0 or type(limit) is not int or not 1<=limit<=100:
        raise ValueError('invalid pagination')
    rows=db.execute('''SELECT o.id,o.snapshot_id,o.data FROM observations o JOIN snapshots s ON s.id=o.snapshot_id
        WHERE o.kind='rewind_assembly_run' AND json_extract(s.options,'$.metadata_snapshot_id')=? ORDER BY o.id''',(metadata_snapshot,)).fetchall()
    output_root=Path(output).resolve() if output is not None else None
    latest={}
    for row in rows:
        record=json.loads(row['data'])
        if output_root is not None:
            path=record.get('output')
            if not isinstance(path,str) or not Path(path).resolve().is_relative_to(output_root): continue
        latest[record['assembly']]={'observation_id':row['id'],'snapshot_id':row['snapshot_id'],
            'assembly':record['assembly'],'status':record['status'],'exit_code':record['exit_code']}
    items=sorted(latest.values(),key=lambda x:x['assembly'])
    for item in items[offset:offset+limit]:
        index=db.execute('''SELECT o.id,o.data FROM observations o JOIN snapshots s ON s.id=o.snapshot_id
            WHERE o.kind='rewind_assembly_index' AND json_extract(s.options,'$.run_snapshot_id')=? ORDER BY o.id DESC LIMIT 1''',(item['snapshot_id'],)).fetchone()
        if index:
            record=json.loads(index['data']); item['index_observation_id']=index['id']; item['index_error']=record.get('index_error')
            item['syntax_snapshot_id']=record.get('syntax_snapshot_id'); item['compile']=record.get('compile')
            item['compile_with_extra_references']=record.get('compile_with_extra_references')
            item['il_snapshot_id']=record.get('il_snapshot_id'); item['il_index_error']=record.get('il_index_error')
    return {'assemblies_recorded':len(items),'counts':dict(Counter(x['status'] for x in items)),
            'items':items[offset:offset+limit],'offset':offset,'next_offset':offset+limit if offset+limit<len(items) else None,
            'notice':'Only finished attempts recorded in ARC are counted; running and not-yet-started assemblies are not included.'}
