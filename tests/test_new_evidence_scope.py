import tempfile
import unittest
from pathlib import Path
from arc.analysis import method_packet
from arc.evidence import validate_references
from arc.core import Entity, Observation, Relation, Snapshot
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.query.control_transfers import control_transfers
from arc.store import connect

class NewEvidenceScopeTests(unittest.TestCase):
    def test_scoped_body_layout_and_transfers(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=connect(Path(tmp)/'db'); w=SQLiteEvidenceWriter(db)
            sha='a'*64; metadata='b'*64; method='r2unity-method:'+metadata+':1'; type_id='r2unity-type:'+metadata+':2'
            native='native-address:'+sha+':pe_rva:0x1000'
            with db:
                for eid in (method,type_id,native): w.entity(Entity(eid,eid,'test'))
                ns=w.snapshot(Snapshot('native-address-candidates',None,options={'metadata_sha256':metadata,'metadata_snapshot_id':'meta','binary_sha256':sha,'address_space':'pe_rva'}))
                w.observation(Observation(ns,method,'metadata_method_candidate',{'metadata_snapshot_id':'meta','declaring_type_id':type_id,'method':{'index':1}}))
                mid=db.execute('select last_insert_rowid()').fetchone()[0]
                w.relation(Relation(ns,method,native,'candidate_native_address',{'method_index':1,'binary_sha256':sha,'metadata_snapshot_id':'meta'},'0x1000'))
                rid=db.execute('select last_insert_rowid()').fetchone()[0]
                ins=[{'address':'0x1000','bytes':'e80b000000','size':5},{'address':'0x1005','bytes':'ffd0','size':2},
                     {'address':'0x1007','bytes':'e914000000','size':5}]
                data={'binary_sha256':sha,'native_snapshot_id':ns,'method_index':1,'architecture':'x86_64','address_space':'pe_rva',
                      'boundary':{'source':'pe_exception_directory','start':'0x1000','end_exclusive':'0x100c'},'instructions':ins}
                sid=w.snapshot(Snapshot('pe-native-body',None,options={'binary_sha256':sha,'native_snapshot_id':ns,'method_index':1}))
                w.observation(Observation(sid,native,'native_body',data)); bid=db.execute('select last_insert_rowid()').fetchone()[0]
                ls=w.snapshot(Snapshot('pe-field-layout-candidate',None,options={'binary_sha256':sha,'metadata_snapshot_id':'meta','type_index':2}))
                w.observation(Observation(ls,type_id,'pe_field_layout_candidate',{'binary_sha256':sha,'metadata_snapshot_id':'meta','type_index':2,'fields':[],'status':'candidate'}))
                lid=db.execute('select last_insert_rowid()').fetchone()[0]
                packet=method_packet(db,method,[mid,bid,lid],[rid])
                self.assertEqual([x['scope'] for x in packet['observations']],['selected_entity','candidate_native_address','candidate_declaring_type'])
                self.assertTrue(validate_references(db,method,[{'kind':'observation','id':lid}],packet['manifest'])['all_valid'])
                with self.assertRaisesRegex(ValueError,'outside supplied'):
                    method_packet(db,method,[bid],[])
                with self.assertRaisesRegex(ValueError,'outside supplied'):
                    method_packet(db,method,[lid],[rid])
                wrong={**data,'method_index':9}; w.observation(Observation(sid,native,'native_body',wrong))
                wrong_id=db.execute('select last_insert_rowid()').fetchone()[0]
                with self.assertRaisesRegex(ValueError,'outside supplied'):
                    method_packet(db,method,[wrong_id],[rid])
                transfers=control_transfers(db,bid,limit=2)
                self.assertEqual([x['kind'] for x in transfers['items']],['direct_call','indirect_call'])
                self.assertEqual(transfers['next_offset'],2)
                self.assertEqual(control_transfers(db,bid,offset=2)['items'][0]['kind'],'external_jump_candidate')
            db.close()
