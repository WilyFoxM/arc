import asyncio
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from arc import store
from arc.bridge import capstone, rewind
from arc.core.sqlite import SQLiteEvidenceReader, SQLiteEvidenceWriter
from arc.merge import call_sites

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
        asyncio.run(run())

if __name__=='__main__': unittest.main()
