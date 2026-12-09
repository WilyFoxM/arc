import tempfile
import unittest
import zipfile
from pathlib import Path
from arc.bridge.apk_inputs import verify_apk
from arc.store import connect

class ApkInputTests(unittest.TestCase):
    def test_hash_matches_and_mismatch_is_retained(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); binary=root/'lib.so';binary.write_bytes(b'code');meta=root/'meta';meta.write_bytes(b'metadata');apk=root/'game.apk'
            with zipfile.ZipFile(apk,'w') as archive:
                archive.writestr('lib/arm64-v8a/libil2cpp.so',b'code')
                archive.writestr('assets/bin/Data/Managed/Metadata/global-metadata.dat',b'metadata')
            db=connect(root/'db')
            try:
                with db:
                    first=verify_apk(db,apk,binary,meta); self.assertTrue(first['all_match'])
                    self.assertEqual(verify_apk(db,apk,binary,meta)['snapshot_id'],first['snapshot_id'])
                    binary.write_bytes(b'other')
                    self.assertFalse(verify_apk(db,apk,binary,meta)['all_match'])
                self.assertEqual(db.execute("select count(*) from observations where kind='unity_apk_input_validation'").fetchone()[0],2)
            finally:db.close()
