"""Match observed type declarations to metadata, without semantic binding."""
import json
from collections import Counter, defaultdict

from ..core import Observation, Relation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter


def index_declarations(connection, metadata_snapshot, syntax_snapshot):
    for sid, source in ((metadata_snapshot, 'r2unity-classes'), (syntax_snapshot, 'csharp-syntax')):
        row = connection.execute('SELECT source FROM snapshots WHERE id=?', (sid,)).fetchone()
        if row is None or row['source'] != source:
            raise ValueError('snapshot has incorrect source: ' + source)
    types = list(connection.execute("SELECT entity_id,data FROM observations WHERE snapshot_id=? AND kind='r2unity_class' ORDER BY entity_id", (metadata_snapshot,)))
    sources = list(connection.execute("SELECT id,entity_id,data FROM observations WHERE snapshot_id=? AND kind='csharp_syntax' ORDER BY id", (syntax_snapshot,)))
    if not types or not sources: raise ValueError('snapshot has no observations')
    declarations = defaultdict(list); statuses = Counter()
    for row in sources:
        data = json.loads(row['data']); statuses[data['status']] += 1
        for item in data.get('types', []):
            declarations[item['full_name']].append((row['entity_id'], row['id'], data['status'], item))
    metadata_names = Counter(); parsed_types = []
    for row in types:
        data = json.loads(row['data']); parsed_types.append((row['entity_id'], data))
        metadata_names[data['name']] += 1
    output = []; matched_types = set(); matched_methods = set(); ambiguous_types = set(); ambiguous_methods = set()
    total_methods = 0
    for entity_id, data in parsed_types:
        methods = data.get('methods', []); total_methods += len(methods)
        matches = declarations.get(data['name'], [])
        metadata_method_counts = Counter((m.get('name'), m.get('parameter_count')) for m in methods)
        if matches: matched_types.add(entity_id)
        if len(matches) > 1 or (matches and metadata_names[data['name']] > 1): ambiguous_types.add(entity_id)
        for source_id, syntax_id, status, decl in matches:
            index = defaultdict(list)
            for method in decl.get('methods', []):
                index[(method['name'], method['parameter_count'])].append(method)
            candidates = []
            for method in methods:
                choices = index.get((method.get('name'), method.get('parameter_count')), [])
                if choices:
                    matched_methods.add((entity_id, method.get('index')))
                    same_signature = metadata_method_counts[(method.get('name'), method.get('parameter_count'))]
                    if len(choices) > 1 or len(matches) > 1 or same_signature > 1 or metadata_names[data['name']] > 1:
                        ambiguous_methods.add((entity_id, method.get('index')))
                    candidates.append({'metadata_method_index': method.get('index'), 'name': method.get('name'),
                        'parameter_count': method.get('parameter_count'),
                        'metadata_methods_with_name_and_parameter_count': same_signature,
                        'source_candidates': [{'line': x['line'], 'parameters': x['parameters'],
                                               'generic_arity': x['generic_arity']} for x in choices]})
            output.append((entity_id, source_id, {'syntax_observation_id': syntax_id,
                'source_type_line': decl['line'], 'source_parse_status': status,
                'full_name': data['name'], 'source_declaration_count': len(matches),
                'metadata_types_with_name': metadata_names[data['name']],
                'identity_status': 'unverified', 'method_candidates': candidates}))
    result = {'metadata_snapshot_id': metadata_snapshot, 'syntax_snapshot_id': syntax_snapshot,
        'types_total': len(types), 'types_with_candidates': len(matched_types),
        'types_without_candidates': len(types)-len(matched_types),
        'types_with_ambiguous_names': len(ambiguous_types), 'type_candidate_relations': len(output),
        'metadata_methods_total': total_methods, 'metadata_methods_with_candidates': len(matched_methods),
        'metadata_methods_with_ambiguous_candidates': len(ambiguous_methods),
        'source_files': len(sources), 'source_parse_status': dict(statuses),
        'type_rule': 'exact_qualified_syntax_name', 'method_rule': 'name_and_parameter_count',
        'attribution': 'unverified_syntax_only'}
    writer = SQLiteEvidenceWriter(connection)
    sid = writer.snapshot(Snapshot('source-declaration-candidates', None,
        options={'metadata_snapshot_id': metadata_snapshot, 'syntax_snapshot_id': syntax_snapshot, 'rule_version': 2},
        limitations=['Matching syntax names is not symbol binding or proof of type identity.',
          'Method name and parameter count do not resolve overloads, parameter types, or behavior.',
          'Different builds, generated members, conditionals and parsing errors can affect matches.']))
    result['snapshot_id'] = sid
    if writer.has_snapshot_data(sid):
        result['status'] = 'already_indexed'; return result
    writer.observation(Observation(sid, None, 'declaration_candidate_summary', result))
    for source, target, value in output:
        writer.relation(Relation(sid, source, target, 'candidate_source_declaration', value,
                                 'line:' + str(value['source_type_line'])))
    result['status'] = 'indexed'
    return result


def coverage(connection, syntax_snapshot, metadata_snapshots):
    if not metadata_snapshots:
        raise ValueError('at least one metadata snapshot is required')
    reports = []
    for metadata_snapshot in metadata_snapshots:
        row = connection.execute('''SELECT o.data FROM observations o JOIN snapshots s ON s.id=o.snapshot_id
            WHERE s.source='source-declaration-candidates' AND o.kind='declaration_candidate_summary'
            AND json_extract(s.options,'$.metadata_snapshot_id')=? AND json_extract(s.options,'$.syntax_snapshot_id')=?
            AND json_extract(s.options,'$.rule_version')=2
            ORDER BY s.id LIMIT 1''', (metadata_snapshot, syntax_snapshot)).fetchone()
        if row is None:
            raise ValueError('declaration candidates not indexed for metadata snapshot: ' + metadata_snapshot)
        reports.append(json.loads(row['data']))
    return {'schema': 'arc.declaration-coverage.v1', 'syntax_snapshot_id': syntax_snapshot,
            'reports': reports, 'notice': 'Counts describe syntactic candidates, not verified identities or complete game coverage.'}
