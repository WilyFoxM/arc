"""Import C# files as source-scoped evidence, without asserting method identity."""
import hashlib
import os
from pathlib import Path

from ..core import Entity, Observation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter

MAX_SOURCE_BYTES = 16 * 1024 * 1024


def import_tree(connection, root, batch_size=100):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError('source root must be a directory')
    if not 1 <= batch_size <= 10000:
        raise ValueError('batch size must be 1..10000')
    writer = SQLiteEvidenceWriter(connection)
    report = {'root': str(root), 'imported': 0, 'already_imported': 0,
              'errors': [], 'skipped_links': [], 'scope': 'csharp_files_only',
              'method_analysis': 'not_performed', 'binary_association': 'not_performed'}
    root_key = str(root)
    pending = 0

    def onerror(exc):
        report['errors'].append({'path': str(exc.filename or root), 'error': str(exc)})

    for directory, dirs, files in os.walk(root, followlinks=False, onerror=onerror):
        directory = Path(directory)
        dirs.sort(); files.sort()
        for name in list(dirs):
            path = directory / name
            if path.is_symlink():
                report['skipped_links'].append(path.relative_to(root).as_posix())
                dirs.remove(name)
        for name in files:
            if not name.lower().endswith('.cs'):
                continue
            path = directory / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                report['skipped_links'].append(rel)
                continue
            try:
                with path.open('rb') as stream:
                    raw = stream.read(MAX_SOURCE_BYTES + 1)
                if len(raw) > MAX_SOURCE_BYTES:
                    raise ValueError('source exceeds 16 MiB limit')
                text = raw.decode('utf-8-sig')
            except (OSError, UnicodeError, ValueError) as exc:
                report['errors'].append({'path': rel, 'error': str(exc)})
                continue
            sha = hashlib.sha256(raw).hexdigest()
            identity = hashlib.sha256((root_key + '\0' + rel).encode('utf-8')).hexdigest()
            eid = 'source-file:' + identity
            options = {'root': root_key, 'relative_path': rel, 'identity': 'source_path',
                       'method_association': 'not_performed'}
            sid = writer.snapshot(Snapshot('csharp-source-file', path, options=options,
                input_sha256=sha, limitations=['File text is source evidence; no method identity, '
                'native mapping, symbol resolution or behavioral correctness is established.']))
            if writer.has_snapshot_data(sid):
                report['already_imported'] += 1
            else:
                writer.entity(Entity(eid, rel, 'source_file', {'root': root_key, 'relative_path': rel}))
                writer.observation(Observation(sid, eid, 'csharp_file', {'text': text}, rel))
                report['imported'] += 1
            pending += 1
            if pending >= batch_size:
                connection.commit()
                pending = 0
    connection.commit()
    return report
