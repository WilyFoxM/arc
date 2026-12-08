import asyncio
import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from arc import store
from arc.bridge import capstone, rewind, csharp
from arc.core.sqlite import SQLiteEvidenceReader, SQLiteEvidenceWriter
from arc.merge import call_sites, compare_call_sites

SOURCE = '''class Demo {
 void Awake() {
   // GetFlag(9)
   GetFlag(2, enabled: true);
   Sink("GetFlag(3)", GetFlag(2, enabled: true));
 }
}'''

class RewindTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); root=Path(self.tmp.name)
        self.path=root/'workspace.sqlite'; self.binary=root/'sample.elf'; self.source=root/'source.cs'
        self.source.write_text(SOURCE,encoding='utf-8')
        header=bytearray(64); header[:6]=b'\x7fELF\x02\x01'
        struct.pack_into('<H',header,18,183); struct.pack_into('<Q',header,32,64)
        struct.pack_into('<HH',header,54,56,1)
        segment=struct.pack('<IIQQQQQQ',1,5,0x100,0x1000,0,8,8,0x1000)
        self.binary.write_bytes(header+segment+bytes(0x100-len(header)-len(segment))+bytes.fromhex('02000094c0035fd6'))
        self.db=store.connect(self.path); self.writer=SQLiteEvidenceWriter(self.db)
        with self.db:
            capstone.capstone(self.writer,self.binary,0x1000,8)
            self.sid=rewind.rewind(self.writer,self.source,'native:0x1000','Awake','test-version',self.binary)
            self.assertEqual(self.sid,rewind.rewind(self.writer,self.source,'native:0x1000','Awake','test-version',self.binary))
        self.reader=SQLiteEvidenceReader(self.db)
        self.ids={r['kind']:r['id'] for r in self.db.execute('select id,kind from observations')}

    def tearDown(self): self.db.close(); self.tmp.cleanup()

    def test_scoped_calls_preserve_spans_and_result_uses(self):
        result=call_sites(self.reader,self.ids['rewind_csharp'],'GetFlag',limit=1)
        self.assertEqual(result['total'],2); self.assertEqual(result['next_offset'],1)
        first=result['items'][0]; self.assertEqual(first['line'],4)
        self.assertEqual(first['result_use']['kind'],'discarded_expression')
        second=call_sites(self.reader,self.ids['rewind_csharp'],'GetFlag',offset=1)['items'][0]
        self.assertEqual(second['result_use']['kind'],'argument_expression')
        self.assertEqual(second['result_use']['argument_index'],1)
        self.assertEqual(SOURCE[slice(*second['span'])], 'GetFlag(2, enabled: true)')
        native=call_sites(self.reader,self.ids['disassembly'],target='0x1008')
        self.assertEqual(native['total'],1); self.assertEqual(native['items'][0]['elf_va'],'0x1000')
        row=self.reader.observation(self.ids['rewind_csharp'])
        self.assertEqual(row['data']['source'],SOURCE)
        self.assertEqual(row['options']['attribution_status'],'user_declared_unverified')
        self.assertEqual(len(self.ids),2)

    def test_csharp_sources_and_scoped_comparison(self):
        corrected=self.source.parent/'corrected.cs'
        corrected.write_text('class Demo { void Awake() { bool x = GetFlag(2); Sink(x); } }',encoding='utf-8')
        with self.db:
            sid=csharp.csharp(self.writer,corrected,'native:0x1000','Awake',self.binary,'corrected','reviewed candidate')
            self.assertEqual(sid,csharp.csharp(self.writer,corrected,'native:0x1000','Awake',self.binary,'corrected','reviewed candidate'))
        ident=self.db.execute('select id from observations where snapshot_id=?',(sid,)).fetchone()['id']
        result=compare_call_sites(self.reader,[self.ids['rewind_csharp'],ident],self.ids['disassembly'],'GetFlag','0x1008')
        self.assertEqual([x['lexical_site_count'] for x in result['source_versions']],[2,1])
        self.assertEqual(result['native']['direct_bl_site_count'],1)
        self.assertEqual(result['source_versions'][1]['source_role'],'corrected')
        self.assertEqual(result['source_versions'][1]['label'],'reviewed candidate')
        self.assertEqual(result['mapping_status'],'user_declared_unverified')
        self.assertEqual(call_sites(self.reader,ident,'GetFlag')['total'],1)
        row=self.reader.observation(ident)
        class Reader:
            def observation(self,i):
                value=self_reader.observation(i)
                if i==ident: value={**row,'options':{**row['options'],'binary_sha256':'b'*64}}
                return value
        self_reader=self.reader
        with self.assertRaisesRegex(ValueError,'SHA-256 mismatch'):
            compare_call_sites(Reader(),[ident],self.ids['disassembly'],'GetFlag','0x1008')
        for ids in ([ident,ident],[],[self.ids['disassembly']]):
            with self.assertRaises(ValueError): compare_call_sites(self.reader,ids,self.ids['disassembly'],'GetFlag','0x1008')

    def test_source_hash_uses_same_frozen_bytes_as_payload(self):
        path=self.source.parent/'changing.cs'
        raw=b'\xef\xbb\xbfclass C {\r\n void Awake() { Before(); }\r\n}\r\n'
        after=b'class C { void Awake() { After(); } }'
        for bridge in ('rewind','csharp'):
            with self.subTest(bridge=bridge):
                path.write_bytes(raw)
                class ConcurrentWriter(SQLiteEvidenceWriter):
                    def snapshot(writer,record):
                        path.write_bytes(after)
                        return super().snapshot(record)
                writer=ConcurrentWriter(self.db)
                with self.db:
                    if bridge=='rewind': sid=rewind.rewind(writer,path,'native:0x1000','Awake','race-test',self.binary)
                    else: sid=csharp.csharp(writer,path,'native:0x1000','Awake',self.binary)
                ident=self.db.execute('select id from observations where snapshot_id=?',(sid,)).fetchone()['id']
                row=self.reader.observation(ident)
                self.assertEqual(row['input_sha256'],hashlib.sha256(raw).hexdigest())
                self.assertNotEqual(row['input_sha256'],hashlib.sha256(after).hexdigest())
                self.assertEqual(row['data']['calls'][0]['callee'],'Before')
                self.assertEqual(row['data']['source'],'class C {\n void Awake() { Before(); }\n}\n')
                self.assertEqual(row['options']['source_text_sha256'],hashlib.sha256(row['data']['source'].encode()).hexdigest())

    def test_selected_line_range_retains_full_source_and_absolute_spans(self):
        path=self.source.parent/'large.cs'
        source='class C {\n string Other() { return $"{1}"; }\n void Awake() {\n  Outer(Inner(2));\n }\n}\n'
        path.write_text(source,encoding='utf-8')
        with self.assertRaises(ValueError): rewind.extract_calls(source,'Awake')
        with self.db:
            a=rewind.rewind(self.writer,path,'native:0x1000','Awake','slice-test',self.binary,3,5)
            b=csharp.csharp(self.writer,path,'native:0x1000','Awake',self.binary,start_line=3,end_line=5)
        for sid in (a,b):
            ident=self.db.execute('select id from observations where snapshot_id=?',(sid,)).fetchone()['id']
            row=self.reader.observation(ident)
            self.assertEqual(row['data']['source'],source)
            self.assertEqual(row['options']['source_selection']['start_line'],3)
            outer,inner=row['data']['calls']
            self.assertEqual(source[slice(*inner['span'])],'Inner(2)')
            self.assertEqual(source[slice(*inner['arguments'][0]['span'])],'2')
            self.assertEqual(inner['line'],4)
            self.assertEqual(inner['result_use']['call_span'],outer['span'])
        for bounds in ((None,5),(3,None),(0,5),(5,3),(3,99)):
            with self.assertRaises(ValueError):
                csharp.csharp(self.writer,path,'native:0x1000','Awake',self.binary,start_line=bounds[0],end_line=bounds[1])

    def test_reject_ambiguous_methods_and_unsupported_source(self):
        for source in ('class C { void Awake() {} void Awake(int n) {} }',
                       'class C { void Awake() { F($"{1}"); } }',
                       'class C { void Awake() { F(1); }'):
            with self.assertRaises(ValueError): rewind.extract_calls(source,'Awake')
        with self.assertRaises(ValueError): call_sites(self.reader,self.ids['rewind_csharp'],target='0x1000')

    def test_mcp_call_inventory(self):
        async def run():
            async with stdio_client(StdioServerParameters(command=sys.executable,args=['-m','arc','serve',str(self.path)])) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    response=await session.call_tool('call_site_inventory',{'observation_id':self.ids['rewind_csharp'],'callee':'GetFlag'})
                    self.assertFalse(response.isError,response.content)
                    result=response.structuredContent or json.loads(response.content[0].text)
                    self.assertEqual(result['total'],2)
                    summary=await session.call_tool('get_observations',{'ids':[self.ids['rewind_csharp']]})
                    result=summary.structuredContent or json.loads(summary.content[0].text)
                    self.assertNotIn('source',result['observations'][0]['data'])
                    self.assertNotIn('calls',result['observations'][0]['data'])
                    response=await session.call_tool('compare_source_native_call_sites',{'source_observation_ids':[self.ids['rewind_csharp']],'native_observation_id':self.ids['disassembly'],'callee':'GetFlag','native_target':'0x1008'})
                    self.assertFalse(response.isError,response.content)
                    result=response.structuredContent or json.loads(response.content[0].text)
                    self.assertEqual(result['source_versions'][0]['lexical_site_count'],2)
                    self.assertEqual(result['native']['direct_bl_site_count'],1)
        asyncio.run(run())

if __name__=='__main__': unittest.main()
