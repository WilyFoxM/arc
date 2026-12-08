import json
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from arc.core import Entity, Observation, Relation, Snapshot
from arc.core.sqlite import SQLiteEvidenceReader, SQLiteEvidenceWriter
from arc.store import connect


class CoreTests(unittest.TestCase):
    def test_roundtrip_preserves_scope_provenance_and_ambiguity(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'workspace.sqlite'
            with closing(connect(path)) as db:
                writer=SQLiteEvidenceWriter(db)
                with db:
                    sid=writer.snapshot(Snapshot('example',None,'1',{'address_space':'elf_va'},['partial']))
                    for ident in ('metadata:method:1','metadata:method:2','native:0x1000'):
                        writer.entity(Entity(ident,ident))
                    for ident in ('metadata:method:1','metadata:method:2'):
                        writer.relation(Relation(sid,ident,'native:0x1000','candidate_address',{'status':'candidate'}))
                    writer.observation(Observation(sid,'native:0x1000','disassembly',{'instructions':['one']},'0x1000'))
                    writer.observation(Observation(sid,'native:0x1000','ghidra',{'instructions':['two']},'0x1000'))
                    self.assertTrue(writer.has_snapshot_data(sid))
                reader=SQLiteEvidenceReader(db)
                self.assertEqual(reader.entity('native:0x1000')['id'],'native:0x1000')
                self.assertIsNone(reader.entity('native:absent'))
                first=reader.observations('native:0x1000',limit=1)
                self.assertTrue(first['truncated']); self.assertEqual(first['next_offset'],1)
                self.assertEqual(first['items'][0]['data'],{'instructions':['one']})
                self.assertEqual(first['items'][0]['source'],'example')
                self.assertEqual(first['items'][0]['options'],{'address_space':'elf_va'})
                second=reader.observations('native:0x1000',offset=1,limit=1)
                self.assertFalse(second['truncated']); self.assertIsNone(second['next_offset'])
                incoming=reader.relations('native:0x1000','in')
                self.assertEqual({x['source_id'] for x in incoming['items']},{'metadata:method:1','metadata:method:2'})
                self.assertTrue(all(x['data']['status']=='candidate' for x in incoming['items']))
                with self.assertRaises(ValueError): reader.relations('native:0x1000','both')
                with self.assertRaises(ValueError): reader.observations('native:0x1000',limit=101)
            with closing(connect(path,readonly=True)) as reopened:
                self.assertEqual(len(SQLiteEvidenceReader(reopened).relations('native:0x1000','in')['items']),2)

    def test_transaction_remains_owned_by_caller(self):
        with tempfile.TemporaryDirectory() as tmp:
            with closing(connect(Path(tmp)/'workspace.sqlite')) as db:
                writer=SQLiteEvidenceWriter(db)
                with self.assertRaises(RuntimeError):
                    with db:
                        writer.entity(Entity('native:0x1','one'))
                        raise RuntimeError('abort')
                self.assertIsNone(SQLiteEvidenceReader(db).entity('native:0x1'))

if __name__=='__main__': unittest.main()
