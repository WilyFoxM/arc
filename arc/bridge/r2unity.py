"""Import r2unity class JSON as attributed, unverified metadata observations."""
import hashlib
import json
from pathlib import Path

from ..core import Entity, Observation, Snapshot
from ..store import digest


def import_classes(writer, path, metadata, binary, tool_version):
    raw = Path(path).read_bytes()
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get('ok') is not True or not isinstance(data.get('classes'), list):
        raise ValueError('expected successful r2unity class JSON')
    classes = data['classes']
    if not classes or len(classes) != data.get('types'):
        raise ValueError('class list is incomplete or truncated')
    seen = set()
    for item in classes:
        if not isinstance(item, dict) or type(item.get('index')) is not int or item['index'] < 0 or item['index'] in seen or not isinstance(item.get('name'), str) or not isinstance(item.get('methods'), list) or not isinstance(item.get('fields'), list):
            raise ValueError('invalid or duplicate r2unity class')
        seen.add(item['index'])
    for key in ('methods', 'fields'):
        if key in data and (type(data[key]) is not int or sum(len(item[key]) for item in classes) != data[key]):
            raise ValueError('r2unity ' + key + ' list is incomplete or truncated')
    metadata_sha, binary_sha = digest(metadata), digest(binary)
    options = {'metadata_sha256': metadata_sha, 'binary_sha256': binary_sha,
               'input_attribution': 'user_declared_unverified',
               'metadata_version': data.get('version'), 'has_ptrs': data.get('has_ptrs'),
               'native_source': data.get('native_source')}
    sid = writer.snapshot(Snapshot('r2unity-classes', path, version=tool_version, options=options,
        input_sha256=hashlib.sha256(raw).hexdigest(), limitations=[
            'Source file and binary/metadata attribution are user declared and unverified.',
            'Names, types, addresses and relationships are tool observations, not verified identities.',
            'Method addresses may be absent, zero or incorrect.']))
    if writer.has_snapshot_data(sid):
        return {'snapshot_id': sid, 'classes': len(classes), 'status': 'already_imported'}
    for item in classes:
        eid = 'r2unity-type:' + metadata_sha + ':' + str(item['index'])
        writer.entity(Entity(eid, item['name'], 'metadata_type',
                             {'metadata_sha256': metadata_sha, 'type_index': item['index']}))
        writer.observation(Observation(sid, eid, 'r2unity_class', item,
                                       'type_index:' + str(item['index'])))
    return {'snapshot_id': sid, 'classes': len(classes), 'status': 'imported'}
