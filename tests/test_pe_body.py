import json
import struct
import tempfile
import unittest
from pathlib import Path
from test_il2cpp_scan import pe, classes
from arc.bridge.r2unity import import_classes
from arc.bridge.native_candidates import import_native_candidates
from arc.bridge.pe_body import import_pe_body
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.store import connect


class PEBodyTests(unittest.TestCase):
    def test_unwind_and_leaf_preview(self):
        for use_unwind in (False,True):
            with self.subTest(unwind=use_unwind), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp); binary=root/'game.dll';raw=pe()
                if use_unwind:
                    opt=0x98;struct.pack_into('<I',raw,opt+108,16);struct.pack_into('<II',raw,opt+112+3*8,0x1100,12)
                    struct.pack_into('<III',raw,0x300,0x2000,0x2001,0x1150)
                binary.write_bytes(raw); metadata=root/'metadata';metadata.write_bytes(b'metadata')
                source=root/'classes';source.write_text(json.dumps(classes()))
                mapping=root/'map';mapping.write_text(json.dumps({'0x2000':[{'method_index':0,'name':'Example.A::Run'}]}))
                db=connect(root/'workspace.sqlite')
                try:
                    ms=import_classes(SQLiteEvidenceWriter(db),source,metadata,binary,'test')['snapshot_id']
                    ns=import_native_candidates(db,mapping,ms,metadata,binary)['snapshot_id']
                    result=import_pe_body(db,ns,0,binary,preview_bytes=4)
                    self.assertEqual(result['boundary']['source'],'pe_exception_directory' if use_unwind else 'none')
                    body=json.loads(db.execute("select data from observations where kind='native_body'").fetchone()[0])
                    self.assertEqual(body['instructions'][0]['mnemonic'],'ret')
                    self.assertEqual(body['stop_reason'],'range_end' if use_unwind else 'return_encountered_not_a_proven_boundary')
                    self.assertEqual(import_pe_body(db,ns,0,binary,preview_bytes=4)['status'],'already_imported')
                    binary.write_bytes(bytes(raw)+b'x')
                    with self.assertRaises(ValueError): import_pe_body(db,ns,0,binary)
                finally: db.close()
