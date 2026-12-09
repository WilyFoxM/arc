import json
import tempfile
import unittest
from pathlib import Path
from arc.bridge.r2unity import import_classes
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.store import connect


class R2UnityTests(unittest.TestCase):
    def test_import_idempotence_and_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); metadata = root / 'metadata'; metadata.write_bytes(b'metadata')
            binary = root / 'binary'; binary.write_bytes(b'binary')
            source = root / 'classes.json'
            data = {'ok': True, 'types': 1, 'classes': [{'index': 0, 'name': 'Example',
                    'methods': [{'name': 'Run', 'addr': 0}], 'fields': []}]}
            source.write_text(json.dumps(data), encoding='utf-8')
            db = connect(root / 'arc.sqlite')
            try:
                writer = SQLiteEvidenceWriter(db)
                self.assertEqual(import_classes(writer, source, metadata, binary, 'test')['status'], 'imported')
                self.assertEqual(import_classes(writer, source, metadata, binary, 'test')['status'], 'already_imported')
                self.assertEqual(db.execute('select count(*) from observations').fetchone()[0], 1)
                data['types'] = 2
                source.write_text(json.dumps(data), encoding='utf-8')
                with self.assertRaises(ValueError):
                    import_classes(writer, source, metadata, binary, 'test')
            finally:
                db.close()
