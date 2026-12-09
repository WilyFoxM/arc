import json
import struct
import tempfile
import unittest
from pathlib import Path

from arc.bridge.native_candidates import import_native_candidates
from arc.bridge.r2unity import import_classes
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.core import Entity, Observation, Relation, Snapshot
from arc.query.native_method import native_method_context
from arc.store import connect


def binary(path):
    raw=bytearray(188); raw[:6]=b'\x7fELF\x02\x01'
    struct.pack_into('<H',raw,18,183); struct.pack_into('<Q',raw,32,64)
    struct.pack_into('<HH',raw,54,56,1)
    struct.pack_into('<Q',raw,40,124); struct.pack_into('<HH',raw,58,64,1)
    struct.pack_into('<IIQQQQQQ',raw,64,1,5,120,0x1000,0,4,4,4)
    raw[120:124]=bytes.fromhex('c0035fd6'); path.write_bytes(raw)


class NativeCandidateTests(unittest.TestCase):
    def test_hash_identity_name_executable_range_and_repeat(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); meta=root/'metadata'; meta.write_bytes(b'metadata')
            elf=root/'binary'; binary(elf)
            export=root/'classes'; export.write_text(json.dumps({'ok':True,'types':1,'classes':[
                {'index':0,'name':'A.C','methods':[{'index':8,'name':'Run'}],'fields':[]}]}))
            mapping=root/'map'; mapping.write_text(json.dumps({'0x1000':[
                {'method_index':8,'name':'A.C::Run'}, {'method_index':8,'name':'A.C::Wrong'},
                {'method_index':9,'name':'A.C::Unknown'}], '0x1004':[{'method_index':8,'name':'A.C::Run'}]}))
            db=connect(root/'arc.sqlite')
            try:
                sid=import_classes(SQLiteEvidenceWriter(db),export,meta,elf,'test')['snapshot_id']
                report=import_native_candidates(db,mapping,sid,meta,elf,'test')
                self.assertEqual(report['accepted_candidates'],1)
                self.assertEqual(report['rejected'],{'metadata_name_mismatch':1,'unknown_method_index':1,'invalid_or_nonexecutable_address':1})
                data=json.loads(db.execute("select data from observations where kind='native_entry_instruction'").fetchone()[0])
                self.assertEqual((data['bytes'],data['mnemonic']),('c0035fd6','ret'))
                writer=SQLiteEvidenceWriter(db)
                writer.entity(Entity('source-file:test','A/C.cs','source_file'))
                candidate=writer.snapshot(Snapshot('source-declaration-candidates',None,
                    options={'metadata_snapshot_id':sid,'rule_version':2}))
                type_id=db.execute("select id from entities where kind='metadata_type'").fetchone()[0]
                writer.relation(Relation(candidate,type_id,'source-file:test','candidate_source_declaration',
                    {'syntax_observation_id':123,'source_type_line':1,'source_parse_status':'parsed',
                     'method_candidates':[{'metadata_method_index':8,'source_candidates':[{'line':4}]}]}))
                context=native_method_context(db,report['snapshot_id'],8)
                self.assertEqual(context['native']['items'][0]['instruction']['mnemonic'],'ret')
                self.assertEqual(context['source']['items'][0]['candidate_lines'],[4])
                self.assertIn('error',native_method_context(db,report['snapshot_id'],999))
                self.assertEqual(import_native_candidates(db,mapping,sid,meta,elf,'test')['status'],'already_imported')
                meta.write_bytes(b'changed')
                with self.assertRaises(ValueError): import_native_candidates(db,mapping,sid,meta,elf,'test')
            finally: db.close()
