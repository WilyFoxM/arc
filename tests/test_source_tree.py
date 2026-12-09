import tempfile
import unittest
from pathlib import Path
from arc.bridge.source_tree import import_tree
from arc.store import connect


class SourceTreeTests(unittest.TestCase):
    def test_import_repeat_change_and_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'source'; root.mkdir()
            source = root / 'Пример.cs'; source.write_text('class A {}', encoding='utf-8')
            (root / 'broken.cs').write_bytes(b'\xff')
            (root / 'ignored.txt').write_text('ignore')
            db = connect(Path(tmp) / 'workspace.sqlite')
            try:
                first = import_tree(db, root, 1)
                self.assertEqual((first['imported'], len(first['errors'])), (1, 1))
                self.assertEqual(import_tree(db, root)['already_imported'], 1)
                source.write_text('class B {}', encoding='utf-8')
                self.assertEqual(import_tree(db, root)['imported'], 1)
                self.assertEqual(db.execute('select count(*) from entities').fetchone()[0], 1)
                self.assertEqual(db.execute('select count(*) from observations').fetchone()[0], 2)
                self.assertEqual(db.execute('select count(*) from relations').fetchone()[0], 0)
            finally:
                db.close()
