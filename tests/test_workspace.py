import json
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from arc.store import connect, query, digest
from arc import importers
from arc.bridge import ghidra as ghidra_bridge, capstone as capstone_bridge
from arc.core.sqlite import SQLiteEvidenceWriter

class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name); self.db=self.root/'w.sqlite'; self.c=connect(self.db); self.writer=SQLiteEvidenceWriter(self.c)
    def tearDown(self): self.c.close(); self.tmp.cleanup()
    def file(self,name,obj):
        p=self.root/name; p.write_text(json.dumps(obj),encoding='utf-8'); return p
    def test_sources_and_candidate_ambiguity(self):
        metadata={'records':[{'normalized_result':{'types':[{'name':'T','namespace':'N'}],'methods':[{'declaring_type':0,'name':'a'},{'declaring_type':0,'name':'b'}]},'limitations':['partial']}], 'evidence_format':2}
        m=self.file('metadata.json',metadata); a=self.file('addresses.json',{'0x1000':[{'method_index':0},{'method_index':1}]})
        with self.c:
            importers.metadata(self.c,m); importers.candidates(self.c,a); importers.candidates(self.c,a)
        self.assertEqual(self.c.execute('select count(*) from relations').fetchone()[0],2)
        self.assertEqual(self.c.execute('select count(*) from observations').fetchone()[0],2)
        self.assertEqual(self.c.execute("select count(*) from relations where kind='candidate_address'").fetchone()[0],2)
    def elf(self):
        path=self.root/'fixture.elf'
        h=bytearray(64); h[:6]=b'\x7fELF\x02\x01'; struct.pack_into('<H',h,18,183); struct.pack_into('<Q',h,32,64); struct.pack_into('<HH',h,54,56,1)
        ph=struct.pack('<IIQQQQQQ',1,5,0x100,0x1000,0,8,8,0x1000)
        path.write_bytes(h+ph+bytes(0x100-len(h)-len(ph))+bytes.fromhex('00d047f9c0035fd6'))
        return path
    def test_ghidra_provenance_and_calls(self):
        binary=self.elf()
        p=self.file('g.json',{'version':'test','program':{'executable_sha256':digest(binary)},'functions':[{'address':'1000','name':'f','instructions':[{'address':'1000','bytes':'00d047f9'}],'references':[{'from':'1004','to':'2000','is_call':True,'target_function':'2000','target_name':'g'}]}], 'symbols':[{'name':'s','address':'1000'}]})
        with self.c: ghidra_bridge.ghidra(self.writer,p,0,binary)
        self.assertEqual(self.c.execute('select source_id,target_id,kind from relations').fetchone()[:],('native:0x1000','native:0x2000','call'))
        self.assertEqual(self.c.execute("select count(*) from observations where kind='symbol'").fetchone()[0],1)
    def test_pcode_marks_only_exported_instruction_anchors(self):
        binary=self.elf()
        f={'address':'1000','name':'f','instructions':[{'address':'1000','bytes':'00d047f9'}],
           'high_pcode':{'representation':'ghidra_high_pcode','blocks':[],
                         'operations':[{'address':'1000','opcode':'STORE'}, {'address':'1004','opcode':'COPY'}]}}
        path=self.file('high.json',{'program':{'executable_sha256':digest(binary)},'functions':[f]})
        with self.c: ghidra_bridge.ghidra(self.writer,path,0,binary); ghidra_bridge.ghidra(self.writer,path,0,binary)
        row=self.c.execute("select data from observations where kind='ghidra_high_pcode'").fetchone()
        high=json.loads(row[0])
        self.assertEqual([o['anchor_in_verified_instructions'] for o in high['operations']],[True,False])
        self.assertEqual(high['outside_verified_instructions'],1)
        self.assertEqual(self.c.execute("select count(*) from observations where kind='ghidra_high_pcode'").fetchone()[0],1)
    def test_conflicting_metadata_and_unknown_identity(self):
        def bundle(sha,name):
            return {'records':[{'normalized_result':{'artifact':{'sha256':sha} if sha else {}, 'types':[{'name':'T'}], 'methods':[{'declaring_type':0,'name':name}]}}]}
        a=self.file('a.json',bundle('a'*64,'a')); b=self.file('b.json',bundle('b'*64,'b')); unknown=self.file('unknown.json',bundle(None,'c'))
        with self.c: importers.metadata(self.c,a)
        for path in (b,unknown):
            with self.assertRaises(ValueError):
                with self.c: importers.metadata(self.c,path)
        self.assertEqual(self.c.execute('select count(*) from snapshots').fetchone()[0],1)
        same=self.file('same.json',bundle('a'*64,'a'))
        with self.c: importers.metadata(self.c,same)
    def test_nested_names(self):
        p=self.file('nested.json',{'records':[{'normalized_result':{'types':[{'name':'Outer','namespace':'N'},{'name':'Inner','declaring_type':0}],'methods':[{'declaring_type':1,'name':'M'}]}}]})
        with self.c: importers.metadata(self.c,p)
        self.assertEqual(self.c.execute('select name from entities').fetchone()[0],'N.Outer.Inner.M')
    def test_mapping_rejected_before_writes_and_operand_detail(self):
        binary=self.elf(); p=self.file('g.json',{'program':{'executable_sha256':digest(binary)},'functions':[{'address':'2000','name':'x','instructions':[{'address':'2000','bytes':'00d047f9'}]}]})
        with self.assertRaises(ValueError):
            with self.c: ghidra_bridge.ghidra(self.writer,p,0,binary)
        self.assertEqual(self.c.execute('select count(*) from snapshots').fetchone()[0],0)
        with self.c: ghidra_bridge.ghidra(self.writer,p,0x1000,binary); capstone_bridge.capstone(self.writer,binary,0x1000,8)
        data=json.loads(self.c.execute("select data from observations where kind='disassembly'").fetchone()[0])
        self.assertEqual(data['instructions'][0]['operands'][1]['memory'],{'base':'x0','index':None,'displacement':4000})
        self.assertTrue(data['decode_complete'])
        with self.assertRaises(ValueError): capstone_bridge.capstone(self.writer,binary,0x1000,1)
        with self.assertRaises(ValueError): ghidra_bridge.ghidra_id('1000',0x2000)
    def test_readonly_queries(self):
        with closing(connect(self.db,readonly=True)) as c:
            self.assertEqual(query(c,'select 1 as n')['rows'],[{'n':1}])
            for sql in ('delete from entities','pragma writable_schema=ON',"attach database ':memory:' as evil"):
                with self.assertRaises(sqlite3.DatabaseError): query(c,sql)
            self.assertTrue(query(c,'select 1 union all select 2',1)['truncated'])
            with self.assertRaises(sqlite3.DatabaseError): query(c,'WITH RECURSIVE x(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM x) SELECT sum(n) FROM x')
if __name__=='__main__': unittest.main()
