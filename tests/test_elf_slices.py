import json
import tempfile
import unittest
from pathlib import Path
from arc.bridge.elf_slices import import_elf_slices
from arc.bridge.il2cpp_scan import scan
from arc.bridge.native_candidates import import_native_candidates
from arc.bridge.r2unity import import_classes
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.store import connect
from test_il2cpp_scan import elf, metadata, classes

class ElfSliceTests(unittest.TestCase):
    def test_slices_preserve_bytes_limits_and_are_resumable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); binary=root/'game.so'; binary.write_bytes(elf())
            meta=root/'metadata'; meta.write_bytes(metadata()); exported=root/'classes.json'; exported.write_text(json.dumps(classes()))
            mapping=root/'map.json'; mapping.write_text(json.dumps(scan(elf(),metadata(),classes())[1]))
            db=connect(root/'workspace.sqlite')
            try:
                with db:
                    ms=import_classes(SQLiteEvidenceWriter(db),exported,meta,binary,'test')['snapshot_id']
                    ns=import_native_candidates(db,mapping,ms,meta,binary)['snapshot_id']
                result=import_elf_slices(db,ns,binary,max_bytes=16,batch_size=1)
                self.assertEqual(result['counts']['imported'],1)
                body=json.loads(db.execute("select data from observations where kind='native_body'").fetchone()[0])
                self.assertEqual(body['raw_bytes'],bytes(elf()[0x400:0x410]).hex())
                self.assertEqual(body['boundary']['source'],'byte_limit')
                self.assertFalse(body['boundary']['verified'])
                self.assertEqual(import_elf_slices(db,ns,binary,max_bytes=16)['counts']['already_imported'],1)
                binary.write_bytes(bytes(elf())+b'x')
                with self.assertRaisesRegex(ValueError,'hash'):
                    import_elf_slices(db,ns,binary)
            finally: db.close()
