import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from arc.bridge.binary_artifact import import_binary_artifact
from arc.store import connect


class BinaryArtifactTests(unittest.TestCase):
    def test_roundtrip_hash_and_repeat(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'input'; raw=bytes(range(256))*40; path.write_bytes(raw)
            db=connect(Path(tmp)/'db')
            with db:
                result=import_binary_artifact(db,path,'native',4096)
                chunks=[json.loads(r[0]) for r in db.execute("select data from observations where snapshot_id=? and kind='binary_artifact_chunk' order by cast(location as integer)",(result['snapshot_id'],))]
                self.assertEqual(b''.join(base64.b64decode(c['content'],validate=True) for c in chunks),raw)
                self.assertEqual(result['sha256'],hashlib.sha256(raw).hexdigest())
                self.assertEqual(import_binary_artifact(db,path,'native',4096)['status'],'already_imported')
                self.assertEqual(len(chunks),3)
            db.close()
