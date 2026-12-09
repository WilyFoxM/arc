import json
import tempfile
import unittest
from pathlib import Path
from arc.bridge.source_tree import import_tree
from arc.bridge.r2unity import import_classes
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.merge.source_candidates import index_source_candidates
from arc.store import connect


class SourceCandidateTests(unittest.TestCase):
    def test_ambiguous_names_and_repeat(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); sources = root / 'src'; sources.mkdir()
            for directory in ('a', 'b'):
                (sources / directory).mkdir()
                (sources / directory / 'Shared.cs').write_text('class Shared {}')
            metadata = root / 'metadata'; metadata.write_bytes(b'metadata')
            binary = root / 'binary'; binary.write_bytes(b'binary')
            export = root / 'classes.json'
            export.write_text(json.dumps({'ok': True, 'types': 2, 'classes': [
                {'index': 0, 'name': 'A.Shared', 'short_name': 'Shared', 'fields': [], 'methods': []},
                {'index': 1, 'name': 'Missing', 'short_name': 'Missing', 'fields': [], 'methods': []}]}))
            db = connect(root / 'arc.sqlite')
            try:
                import_tree(db, sources)
                sid = import_classes(SQLiteEvidenceWriter(db), export, metadata, binary, 'test')['snapshot_id']
                result = index_source_candidates(db, sid, sources)
                self.assertEqual((result['types_with_candidates'], result['types_without_candidates'],
                                  result['types_with_multiple_file_candidates'], result['candidate_relations']), (1, 1, 1, 2))
                self.assertEqual(index_source_candidates(db, sid, sources)['status'], 'already_indexed')
                self.assertEqual(db.execute('select count(*) from relations').fetchone()[0], 2)
            finally:
                db.close()
