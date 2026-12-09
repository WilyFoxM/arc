"""Generate explicitly unverified filename-to-metadata type candidates."""
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath

from ..core import Observation, Relation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter


def index_source_candidates(connection, metadata_snapshot, source_root):
    root = str(Path(source_root).resolve(strict=True))
    snapshot = connection.execute("SELECT source FROM snapshots WHERE id=?", (metadata_snapshot,)).fetchone()
    if snapshot is None or snapshot['source'] != 'r2unity-classes':
        raise ValueError('expected an r2unity-classes snapshot')
    files = list(connection.execute("SELECT id,name FROM entities WHERE kind='source_file' AND json_extract(metadata,'$.root')=? ORDER BY id", (root,)))
    if not files:
        raise ValueError('no imported source files for this root')
    types = list(connection.execute("SELECT entity_id,data FROM observations WHERE snapshot_id=? AND kind='r2unity_class' ORDER BY entity_id", (metadata_snapshot,)))
    if not types:
        raise ValueError('metadata snapshot contains no classes')
    by_name = defaultdict(list)
    for row in files:
        by_name[PurePosixPath(row['name']).stem].append(row['id'])
    named_types = [(row['entity_id'], json.loads(row['data']).get('short_name')) for row in types]
    type_counts = Counter(name for _, name in named_types if isinstance(name, str))
    candidates = []
    matched, ambiguous = 0, 0
    shared_type_names = 0
    for type_id, name in named_types:
        paths = by_name.get(name, []) if isinstance(name, str) else []
        if paths:
            matched += 1
            ambiguous += len(paths) > 1
            shared_type_names += type_counts[name] > 1
            candidates.extend((type_id, file_id, name, len(paths), type_counts[name]) for file_id in paths)
    file_set = hashlib.sha256('\n'.join(row['id'] for row in files).encode()).hexdigest()
    options = {'metadata_snapshot_id': metadata_snapshot, 'source_root': root,
               'source_entity_set_sha256': file_set, 'rule': 'exact_case_sensitive_filename_stem', 'rule_version': 2}
    result = {'metadata_snapshot_id': metadata_snapshot, 'source_root': root,
              'types_total': len(types), 'source_files_total': len(files),
              'types_with_candidates': matched, 'types_without_candidates': len(types)-matched,
              'types_with_multiple_file_candidates': ambiguous, 'candidate_relations': len(candidates),
              'matched_types_with_shared_short_name': shared_type_names,
              'attribution': 'unverified_filename_only', 'source_set': 'previously_imported_entities'}
    writer = SQLiteEvidenceWriter(connection)
    sid = writer.snapshot(Snapshot('source-type-candidates', None, options=options,
        limitations=['Exact filename stem is a heuristic, not evidence of symbol identity.',
                     'Coverage describes imported files, not all project code.',
                     'Metadata and source may derive from different builds or platforms.']))
    result['snapshot_id'] = sid
    if writer.has_snapshot_data(sid):
        result['status'] = 'already_indexed'
        return result
    writer.observation(Observation(sid, None, 'source_type_candidate_summary', result))
    for type_id, file_id, name, count, type_count in candidates:
        writer.relation(Relation(sid, type_id, file_id, 'candidate_source_file',
            {'rule': 'exact_case_sensitive_filename_stem', 'short_name': name,
             'candidate_files_for_type': count, 'types_with_short_name': type_count,
             'identity_status': 'unverified'}, name))
    result['status'] = 'indexed'
    return result
