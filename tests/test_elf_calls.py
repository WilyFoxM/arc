import tempfile
import unittest
from pathlib import Path
from arc.core import Entity, Observation, Relation, Snapshot
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.merge.elf_calls import direct_call_target, index_elf_calls
from arc.store import connect


class ElfCallsTests(unittest.TestCase):
    def test_bl_sign_extension_and_non_call(self):
        self.assertEqual(direct_call_target(0x1000, bytes.fromhex('02000094')), 0x1008)
        self.assertEqual(direct_call_target(0x1000, bytes.fromhex('ffffff97')), 0xffc)
        self.assertIsNone(direct_call_target(0x1000, bytes.fromhex('c0035fd6')))
        with self.assertRaises(ValueError):
            direct_call_target(0x1000, b'\x00')

    def test_index_links_only_known_targets_and_resumes(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = connect(Path(tmp)/'db'); w = SQLiteEvidenceWriter(db); sha='a'*64
            source='native-address:'+sha+':elf_va:0x1000'; target='native-address:'+sha+':elf_va:0x1008'
            with db:
                for eid in (source,target,'method'):
                    w.entity(Entity(eid,eid,'test',{}))
                native=w.snapshot(Snapshot('native-address-candidates',None,options={}))
                w.relation(Relation(native,'method',target,'candidate_native_address',{},'0x1008'))
                slices=w.snapshot(Snapshot('elf-native-slices',None,options={'binary_sha256':sha,'native_snapshot_id':native}))
                body={'binary_sha256':sha,'native_snapshot_id':native,'architecture':'aarch64','instructions':[
                    {'address':'0x1000','bytes':'02000094'}, {'address':'0x1004','bytes':'02000094'}]}
                w.observation(Observation(slices,source,'native_body',body,'0x1000'))
            result=index_elf_calls(db,slices,1)
            self.assertEqual(result['counts']['linked_calls'],1)
            self.assertEqual(result['counts']['unresolved_calls'],1)
            self.assertEqual(db.execute("select count(*) from relations where kind='candidate_native_call'").fetchone()[0],1)
            self.assertEqual(index_elf_calls(db,slices,1)['counts']['already_indexed'],1)
            self.assertEqual(db.execute("select count(*) from relations where kind='candidate_native_call'").fetchone()[0],1)
            db.close()
