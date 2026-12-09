"""Persist completed Rewind attempt logs with their exact run identity."""
import hashlib
import json
from collections import Counter
from pathlib import Path
from ..core import Observation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter


def index_logs(db, metadata_snapshot, output):
    root = Path(output).resolve(strict=True)
    if not root.is_dir():
        raise ValueError('output must be an existing directory')
    runs = db.execute('''SELECT o.snapshot_id,o.data FROM observations o JOIN snapshots s ON s.id=o.snapshot_id
        WHERE o.kind='rewind_assembly_run' AND json_extract(s.options,'$.metadata_snapshot_id')=?''', (metadata_snapshot,)).fetchall()
    writer = SQLiteEvidenceWriter(db); counts = Counter(); errors = []
    for row in runs:
        record = json.loads(row['data']); path = Path(record.get('log', '')).resolve()
        if not path.is_relative_to(root):
            continue
        try:
            if not path.is_file() or path.stat().st_size > 16 * 1024 * 1024:
                raise ValueError('missing or oversized log')
            raw = path.read_bytes(); text = raw.decode('utf-8-sig', 'strict'); sha = hashlib.sha256(raw).hexdigest()
            settings = {'rewind_run_snapshot_id': row['snapshot_id'], 'metadata_snapshot_id': metadata_snapshot,
                        'assembly': record['assembly'], 'log_sha256': sha, 'rule_version': 1}
            sid = writer.snapshot(Snapshot('rewind-run-log', path, options=settings, input_sha256=sha,
                limitations=['The log is tool output and does not establish recovered behavior.']))
            if writer.has_snapshot_data(sid):
                counts['already_indexed'] += 1
                continue
            writer.observation(Observation(sid, None, 'rewind_run_log', {'text': text, 'assembly': record['assembly'],
                'run_snapshot_id': row['snapshot_id'], 'log_sha256': sha}, record['assembly']))
            counts['indexed'] += 1
        except (OSError, UnicodeError, ValueError) as exc:
            errors.append({'run_snapshot_id': row['snapshot_id'], 'assembly': record.get('assembly'), 'error': str(exc)})
    return {'counts': dict(counts), 'errors': errors}
