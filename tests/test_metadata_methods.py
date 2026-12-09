import json
import tempfile
import unittest
from pathlib import Path
from arc.core import Entity, Observation, Snapshot
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.merge.metadata_methods import index_methods
from arc.query.native_method import native_method_context
from arc.store import connect

class MetadataMethodTests(unittest.TestCase):
    def test_metadata_method_without_native_pointer_is_queryable(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=connect(Path(tmp)/'db');w=SQLiteEvidenceWriter(db); sha='a'*64; binary='b'*64
            with db:
                ms=w.snapshot(Snapshot('r2unity-classes',None,options={'metadata_sha256':sha,'binary_sha256':binary}))
                type_id='r2unity-type:'+sha+':0';w.entity(Entity(type_id,'A','metadata_type'))
                w.observation(Observation(ms,type_id,'r2unity_class',{'name':'A','methods':[{'index':3,'name':'Missing','parameter_count':0}]}))
                ns=w.snapshot(Snapshot('native-address-candidates',None,options={'metadata_snapshot_id':ms,'metadata_sha256':sha,'binary_sha256':binary}))
                self.assertEqual(index_methods(db,ms)['methods'],1)
                self.assertEqual(index_methods(db,ms)['status'],'already_indexed')
            value=native_method_context(db,ns,3)
            self.assertEqual(value['method_name'],'Missing')
            self.assertEqual(value['native_mapping_status'],'no_indexed_candidate')
            self.assertEqual(value['native']['items'],[])
            db.close()
