import json
import tempfile
import unittest
from pathlib import Path
from arc.core import Entity, Observation, Relation, Snapshot
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.merge.pe_body_references import index_body_references
from arc.store import connect

class BodyReferenceTests(unittest.TestCase):
    def test_direct_call_and_field_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=connect(Path(tmp)/'db'); w=SQLiteEvidenceWriter(db)
            sha='a'*64; meta='b'*64; method='r2unity-method:'+meta+':1'; type_id='r2unity-type:'+meta+':2'
            entry='native-address:'+sha+':pe_rva:0x1000'; target='native-address:'+sha+':pe_rva:0x1010'
            with db:
                for eid in (method,type_id,entry,target): w.entity(Entity(eid,eid,'test'))
                ns=w.snapshot(Snapshot('native-address-candidates',None,options={'metadata_sha256':meta,'metadata_snapshot_id':'metadata','binary_sha256':sha}))
                w.observation(Observation(ns,method,'metadata_method_candidate',{'declaring_type_id':type_id}))
                w.relation(Relation(ns,method,target,'candidate_native_address',{},'0x1010'))
                body={'binary_sha256':sha,'address_space':'pe_rva','architecture':'x86_64','native_snapshot_id':ns,'method_index':1,
                    'instructions':[{'address':'0x1000','bytes':'f30f10412c','size':5}, {'address':'0x1005','bytes':'e806000000','size':5}]}
                bs=w.snapshot(Snapshot('pe-native-body',None)); w.observation(Observation(bs,entry,'native_body',body))
                ls=w.snapshot(Snapshot('pe-field-layout-candidate',None)); w.observation(Observation(ls,type_id,'pe_field_layout_candidate',
                    {'binary_sha256':sha,'metadata_snapshot_id':'metadata','type_index':2,'fields':[{'field_index':7,'name':'Cost','offset':44,'storage':'instance'}]}))
                body_id=db.execute("select id from observations where kind='native_body'").fetchone()[0]
                layout_id=db.execute("select id from observations where kind='pe_field_layout_candidate'").fetchone()[0]
                result=index_body_references(db,body_id,layout_id)
                self.assertEqual((result['calls'],result['field_displacement_matches']),(1,1))
                data=json.loads(db.execute("select data from observations where kind='pe_body_references'").fetchone()[0])
                self.assertEqual(data['calls'][0]['candidate_method_count'],1)
                self.assertEqual(data['field_displacement_matches'][0]['base_register'],'rcx')
                self.assertEqual(index_body_references(db,body_id,layout_id)['snapshot_id'],result['snapshot_id'])
            db.close()
