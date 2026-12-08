import json
import struct
import tempfile
import unittest
from pathlib import Path
from arc.bridge import capstone, ghidra
from arc.store import digest, connect
from arc.core.sqlite import SQLiteEvidenceReader, SQLiteEvidenceWriter


class MemoryEvidenceWriter:
    def __init__(self):
        self.hashes=[]; self.snapshots=[]; self.entities=[]; self.observations=[]; self.relations=[]
    def native_binary_hashes(self): return iter(self.hashes)
    def snapshot(self, record): self.snapshots.append(record); return 'snapshot'
    def has_snapshot_data(self, snapshot_id): return False
    def entity(self, record): self.entities.append(record)
    def observation(self, record): self.observations.append(record)
    def relation(self, record): self.relations.append(record)


class BridgeContractTests(unittest.TestCase):
    def test_bridges_accept_writer_without_sqlite_and_reject_binary_conflict(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); binary=root/'test.elf'
            header=bytearray(64); header[:6]=b'\x7fELF\x02\x01'
            struct.pack_into('<H',header,18,183); struct.pack_into('<Q',header,32,64)
            struct.pack_into('<HH',header,54,56,1)
            segment=struct.pack('<IIQQQQQQ',1,5,0x100,0x1000,0,8,8,0x1000)
            binary.write_bytes(header+segment+bytes(0x100-len(header)-len(segment))+bytes.fromhex('00d047f9c0035fd6'))
            export=root/'ghidra.json'
            export.write_text(json.dumps({'program':{'executable_sha256':digest(binary)},'functions':[{'address':'1000','instructions':[{'address':'1000','bytes':'00d047f9'}]}]}),encoding='utf-8')
            writer=MemoryEvidenceWriter()
            self.assertEqual(ghidra.ghidra(writer,export,binary=binary),'snapshot')
            self.assertEqual(capstone.capstone(writer,binary,0x1000,8),'snapshot')
            self.assertEqual([o.kind for o in writer.observations],['ghidra','disassembly'])
            self.assertEqual(writer.observations[0].data['verification']['byte_match_status'],'matched')
            writer.hashes=['f'*64]
            for run in (lambda: ghidra.ghidra(writer,export,binary=binary),lambda: capstone.capstone(writer,binary,0x1000,8)):
                before=len(writer.snapshots)
                with self.assertRaises(ValueError): run()
                self.assertEqual(len(writer.snapshots),before)

    def test_address_normalization_import_order_and_legacy_reads(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); binary=root/'test.elf'
            header=bytearray(64); header[:6]=b'\x7fELF\x02\x01'
            struct.pack_into('<H',header,18,183); struct.pack_into('<Q',header,32,64)
            struct.pack_into('<HH',header,54,56,1)
            segment=struct.pack('<IIQQQQQQ',1,5,0x100,0x1000,0,8,8,0x1000)
            binary.write_bytes(header+segment+bytes(0x100-len(header)-len(segment))+bytes.fromhex('00d047f9c0035fd6'))
            export=root/'ghidra.json'
            export.write_text(json.dumps({'program':{'executable_sha256':digest(binary)},'functions':[{
                'address':'101000','name':'OriginalName','instructions':[{'address':'101000','bytes':'00d047f9'}],
                'references':[{'from':'101000','to':'101004','target_name':'Target'}]}]}),encoding='utf-8')
            for order in (0,1):
                db=connect(root/f'{order}.sqlite'); writer=SQLiteEvidenceWriter(db)
                with db:
                    if order==0: ghidra.ghidra(writer,export,0x100000,binary)
                    capstone.capstone(writer,binary,0x1000,8)
                    if order==1: ghidra.ghidra(writer,export,0x100000,binary)
                reader=SQLiteEvidenceReader(db)
                for address in ('1000','1004'):
                    entity=reader.entity('native:0x'+address)
                    self.assertEqual(entity['metadata'],{'address':'0x'+address,'address_space':'elf_va'})
                    self.assertEqual(entity['name'],'native:0x'+address)
                self.assertEqual(reader.observations('native:0x1000')['items'][-1 if order==1 else 0]['location'],'101000')
                with db: db.execute("update entities set metadata=? where id='native:0x1000'",(json.dumps({'address':'101000'}),))
                self.assertEqual(reader.entity('native:0x1000')['metadata'],{'address':'0x1000','address_space':'elf_va'})
                db.close()

if __name__=='__main__': unittest.main()
