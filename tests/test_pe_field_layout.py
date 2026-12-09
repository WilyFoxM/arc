import json
import struct
import tempfile
import unittest
from pathlib import Path

from arc.bridge.il2cpp_scan import Image
from arc.bridge.pe_field_layout import import_field_layout, registrations
from arc.bridge.r2unity import import_classes
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.store import connect
from test_il2cpp_scan import pe, metadata, classes


def fixture():
    raw=pe(); base=0x180000000
    words=[0]*16
    words[6:8]=[1,base+0x1210]
    words[10:14]=[1,base+0x1200,1,base+0x1220]
    struct.pack_into('<16Q',raw,0x300,*words)
    struct.pack_into('<Q',raw,0x400,base+0x1230)
    struct.pack_into('<Q',raw,0x410,base+0x1240)
    struct.pack_into('<i',raw,0x430,40)
    struct.pack_into('<QI',raw,0x440,123,0x000c0006)
    return raw


class FieldLayoutTests(unittest.TestCase):
    def test_registration_uniqueness_and_field_provenance(self):
        raw=fixture()
        self.assertEqual(len(registrations(raw,Image(raw),1)),1)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); binary=root/'game.dll'; binary.write_bytes(raw)
            meta=root/'metadata'; meta.write_bytes(metadata())
            c=classes(); c['classes'][0]['fields']=[{'index':0,'name':'Cost','type_index':0}]
            source=root/'classes.json'; source.write_text(json.dumps(c))
            db=connect(root/'workspace.sqlite')
            try:
                with db:
                    sid=import_classes(SQLiteEvidenceWriter(db),source,meta,binary,'test')['snapshot_id']
                    result=import_field_layout(db,sid,0,binary)
                    field=result['fields'][0]
                    self.assertEqual((field['offset'],field['storage'],field['primitive_type_candidate']),(40,'instance','float32'))
                    obs=json.loads(db.execute("select data from observations where kind='pe_field_layout_candidate'").fetchone()[0])
                    self.assertEqual((obs['status'],obs['metadata_snapshot_id']),('candidate',sid))
                    self.assertEqual(import_field_layout(db,sid,0,binary)['status'],'already_imported')
                    with self.assertRaisesRegex(ValueError,'metadata registration candidates'):
                        import_field_layout(db,sid,0,binary,'0x999')
                binary.write_bytes(raw+b'x')
                with self.assertRaisesRegex(ValueError,'binary hash'):
                    import_field_layout(db,sid,0,binary)
            finally: db.close()

    def test_missing_and_byref_registration(self):
        raw=fixture(); struct.pack_into('<I',raw,0x448,0x400c0016)
        self.assertEqual(len(registrations(raw,Image(raw),1)),1)
        struct.pack_into('<Q',raw,0x300+12*8,2)
        self.assertEqual(registrations(raw,Image(raw),1),[])
