"""Run the ARC Roslyn syntax extractor on imported source observations."""
import hashlib
import json
import subprocess
from collections import Counter
from pathlib import Path

from ..core import Observation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter
from ..store import digest, snapshot_id


def index_syntax(connection, source_root, dotnet, extractor, timeout=600):
    root = str(Path(source_root).resolve(strict=True))
    exe = Path(dotnet).resolve(strict=True)
    helper = Path(extractor).resolve(strict=True)
    if not exe.is_file() or not helper.is_file() or not 1 <= timeout <= 3600:
        raise ValueError('invalid dotnet, extractor, or timeout')
    roslyn = helper.parent / 'Microsoft.CodeAnalysis.CSharp.dll'
    core = helper.parent / 'Microsoft.CodeAnalysis.dll'
    if not roslyn.is_file() or not core.is_file():
        raise ValueError('extractor Roslyn libraries are missing')
    rows = list(connection.execute('''SELECT o.id,o.entity_id,o.data FROM observations o
        JOIN entities e ON e.id=o.entity_id WHERE o.kind='csharp_file' AND e.kind='source_file'
        AND json_extract(e.metadata,'$.root')=? AND o.id=(SELECT max(x.id) FROM observations x
        WHERE x.entity_id=o.entity_id AND x.kind='csharp_file') ORDER BY o.id''', (root,)))
    if not rows:
        raise ValueError('no source observations for root')
    ids = [row['id'] for row in rows]
    options = {'source_root': root, 'source_observation_ids_sha256': hashlib.sha256(
        json.dumps(ids, separators=(',', ':')).encode()).hexdigest(),
        'extractor_sha256': digest(helper), 'roslyn_sha256': digest(roslyn),
        'roslyn_core_sha256': digest(core), 'language_version': 'latest', 'extractor_version': 1}
    writer = SQLiteEvidenceWriter(connection)
    limitations=['Syntax only: no binding, symbol resolution, conditional compilation configuration, or correctness proof.',
                 'Latest imported observation per file; deleted files can remain in the workspace.']
    sid=snapshot_id('csharp-syntax',options=options,limitations=limitations)
    if writer.has_snapshot_data(sid):
        return {'snapshot_id': sid, 'status': 'already_indexed', 'files': len(rows)}
    payload = ''.join(json.dumps({'id': row['id'], 'text': json.loads(row['data'])['text']}, ensure_ascii=True) + '\n' for row in rows)
    result = subprocess.run([str(exe), str(helper)], input=payload, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, encoding='utf-8', timeout=timeout, shell=False)
    if result.returncode:
        raise ValueError('syntax extractor failed: ' + result.stderr[:1000])
    lines = result.stdout.splitlines()
    if len(lines) != len(rows):
        raise ValueError('syntax extractor returned incomplete output')
    sid=writer.snapshot(Snapshot('csharp-syntax',None,options=options,limitations=limitations))
    if writer.has_snapshot_data(sid):
        return {'snapshot_id':sid,'status':'already_indexed','files':len(rows)}
    counts = Counter()
    for row, line in zip(rows, lines):
        item = json.loads(line)
        if item.get('id') != row['id'] or item.get('status') not in ('parsed', 'parsed_with_errors', 'error'):
            raise ValueError('syntax extractor returned invalid attribution')
        counts[item['status']] += 1
        counts['types'] += len(item.get('types', []))
        counts['methods'] += sum(len(t['methods']) for t in item.get('types', []))
        item['source_observation_id'] = row['id']
        writer.observation(Observation(sid, row['entity_id'], 'csharp_syntax', item, 'observation:' + str(row['id'])))
    return {'snapshot_id': sid, 'status': 'indexed', 'files': len(rows), 'counts': dict(counts)}
