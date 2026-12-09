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
from arc.query import call_context
from arc.merge import call_sites, compare_call_sites, index_call_claims, list_call_claims, get_call_claim, associate_call_claims, list_call_associations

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

    def test_indexed_call_claims_preserve_source_scope_and_are_paginated(self):
        source=self.ids['rewind_csharp']; native=self.ids['disassembly']; sha=store.digest(self.binary)
        with self.db:
            first=index_call_claims(self.reader,self.writer,source,0,2)
            self.assertEqual((first['added'],first['next_offset'],first['unit']),(2,2,'source_calls'))
            last=index_call_claims(self.reader,self.writer,source,2,2)
            self.assertEqual((last['added'],last['next_offset']),(1,None))
            repeat=index_call_claims(self.reader,self.writer,source)
            self.assertEqual((repeat['added'],repeat['already_present']),(0,3))
            native_result=index_call_claims(self.reader,self.writer,native)
            self.assertEqual((native_result['added'],native_result['unit']),(1,'native_instructions'))
        values=[]; offset=0
        while offset is not None:
            page=list_call_claims(self.reader,'native:0x1000',sha,offset,2)
            self.assertLessEqual(len(json.dumps(page).encode()),65536)
            values.extend(page['items']); offset=page['next_offset']
        self.assertEqual(len(values),4)
        lexical=[item for item in values if item['form']=='lexical_csharp']
        native_claim=[item for item in values if item['form']=='native_direct_bl'][0]
        self.assertEqual(len(lexical),3)
        self.assertEqual(native_claim['target'],{'space':'elf_va','address':'0x1008'})
        self.assertEqual(native_claim['arguments_status'],'unknown')
        self.assertEqual(native_claim['basis_pointer'],'/instructions/0')
        self.assertEqual([x['target']['name'] for x in lexical].count('GetFlag'),2)
        detail=get_call_claim(self.reader,lexical[0]['id'])['claim']
        self.assertEqual(detail['observation_id'],source)
        self.assertEqual(detail['basis']['observation_pointer'],lexical[0]['basis_pointer'])
        self.assertIn('arguments',detail['value'])
        self.assertTrue(all(x['location_space']=='source_char' for x in lexical))
        raw=self.db.execute("select value,basis from claims where property='call.site' and observation_id=? order by location",(source,)).fetchall()
        self.assertTrue(any(json.loads(x['value'])['arguments'] for x in raw))
        self.assertTrue(all(json.loads(x['basis'])['observation_pointer'].startswith('/calls/') for x in raw))
        self.assertEqual(list_call_claims(self.reader,'native:0x1000','f'*64)['items'],[])
        for bad in (-1,999):
            with self.assertRaises(ValueError):
                with self.db: index_call_claims(self.reader,self.writer,source,bad)
        self.assertEqual(self.db.execute("select count(*) from claims where property='call.site'").fetchone()[0],4)

    def test_user_call_associations_preserve_alternatives_and_bases(self):
        source=self.ids['rewind_csharp']; native=self.ids['disassembly']; sha=store.digest(self.binary)
        with self.db:
            index_call_claims(self.reader,self.writer,source)
            index_call_claims(self.reader,self.writer,native)
        page=list_call_claims(self.reader,'native:0x1000',sha,limit=100)
        source_ids=[x['id'] for x in page['items'] if x['target'].get('name')=='GetFlag']
        native_id=next(x['id'] for x in page['items'] if x['form']=='native_direct_bl')
        with self.db:
            first=associate_call_claims(self.reader,self.writer,source_ids[0],native_id,'review hypothesis')
            same=associate_call_claims(self.reader,self.writer,source_ids[0],native_id,'review hypothesis')
            second=associate_call_claims(self.reader,self.writer,source_ids[1],native_id,'review hypothesis')
        self.assertTrue(first['added']); self.assertFalse(same['added']); self.assertTrue(second['added'])
        page=list_call_associations(self.reader,'native:0x1000',sha,limit=1)
        self.assertTrue(page['truncated']); self.assertEqual(page['next_offset'],1)
        last=list_call_associations(self.reader,'native:0x1000',sha,offset=1,limit=1)
        self.assertFalse(last['truncated'])
        self.assertEqual({page['items'][0]['value']['source_claim_id'],last['items'][0]['value']['source_claim_id']},set(source_ids))
        for item in page['items']+last['items']:
            self.assertEqual(item['value']['status'],'candidate')
            self.assertEqual(item['value']['native_claim_id'],native_id)
            self.assertEqual(item['basis']['asserted_by'],'user')
            self.assertEqual(item['basis']['native_observation_id'],native)
            self.assertEqual(item['basis']['reason'],'review hypothesis')
        with self.assertRaises(ValueError):
            associate_call_claims(self.reader,self.writer,native_id,source_ids[0])
        original_reader=self.reader
        class DifferentReader:
            def call_claim(self, ident):
                value=original_reader.call_claim(ident)
                if ident==native_id: value['binary_sha256']='f'*64
                return value
        with self.assertRaisesRegex(ValueError,'same binary'):
            associate_call_claims(DifferentReader(),self.writer,source_ids[0],native_id)
        class OtherEntityReader:
            def call_claim(self, ident):
                value=original_reader.call_claim(ident)
                if ident==native_id: value['entity_id']='native:0x2000'
                return value
        with self.assertRaisesRegex(ValueError,'same entity'):
            associate_call_claims(OtherEntityReader(),self.writer,source_ids[0],native_id)
        with self.assertRaises(ValueError):
            associate_call_claims(self.reader,self.writer,source_ids[0],native_id,'x'*513)
        self.assertEqual(list_call_associations(self.reader,'native:0x1000','f'*64)['items'],[])
        context=call_context(self.reader,'native:0x1000',sha.upper(),'GetFlag','0x1008',limit=1)
        self.assertEqual(context['coverage'],'indexed_claims_only_unknown_completeness')
        sections=context['sections']
        self.assertEqual([len(sections[k]['items']) for k in ('source','native','associations')],[1,1,1])
        self.assertEqual([sections[k]['next_offset'] for k in ('source','native','associations')],[1,None,1])
        self.assertEqual(sections['source']['items'][0]['argument_count'],2)
        self.assertEqual(sections['native']['items'][0]['arguments_status'],'unknown')
        self.assertEqual(sections['associations']['items'][0]['status'],'candidate')
        second_page=call_context(self.reader,'native:0x1000',sha,'GetFlag','1008',1,1,1,1)
        self.assertEqual([len(second_page['sections'][k]['items']) for k in ('source','native','associations')],[1,0,1])
        self.assertIsNone(second_page['sections']['source']['next_offset'])
        self.assertIsNone(second_page['sections']['associations']['next_offset'])
        empty=call_context(self.reader,'native:0x1000',sha,'Unknown','0x1008')
        self.assertEqual(empty['sections']['source']['items'],[])
        self.assertEqual(empty['sections']['associations']['items'],[])
        with self.assertRaises(ValueError): call_context(self.reader,'native:0x1000',sha,'','0x1008')

    def test_context_has_independent_byte_budgets_and_continuations(self):
        class LargeReader:
            def entity(self, ident): return {'id':ident}
            def filtered_call_context(self, entity, sha, callee, target, so, no, ao, limit):
                values=[{'id':f'{i:064x}','value':{'status':'candidate','source_claim_id':'a'*64,
                          'native_claim_id':'b'*64},'basis':{'asserted_by':'user','reason':'Ж'*512}}
                         for i in range(50)]
                def page(rows,offset):
                    return {'items':rows[offset:offset+limit], 'offset':offset,
                            'next_offset':offset+limit if offset+limit<len(rows) else None}
                return {'source':page([],so),'native':page([],no),'associations':page(values,ao)}
        reader=LargeReader(); offset=0; found=[]
        while offset is not None:
            result=call_context(reader,'native:0x1000','a'*64,'GetFlag','0x1008',association_offset=offset,limit=50)
            self.assertLessEqual(len(json.dumps(result).encode()),65536)
            part=result['sections']['associations']; found.extend(x['claim_id'] for x in part['items'])
            previous=offset; offset=part['next_offset']
            if offset is not None: self.assertGreater(offset,previous)
        self.assertEqual(len(found),50); self.assertEqual(len(set(found)),50)

    def test_reject_ambiguous_methods_and_unsupported_source(self):
        for source in ('class C { void Awake() {} void Awake(int n) {} }',
                       'class C { void Awake() { F($"{1}"); } }',
                       'class C { void Awake() { F(1); }'):
            with self.assertRaises(ValueError): rewind.extract_calls(source,'Awake')
        with self.assertRaises(ValueError): call_sites(self.reader,self.ids['rewind_csharp'],target='0x1000')

    def test_mcp_call_inventory(self):
        with self.db:
            index_call_claims(self.reader,self.writer,self.ids['rewind_csharp'])
            index_call_claims(self.reader,self.writer,self.ids['disassembly'])
            items=list_call_claims(self.reader,'native:0x1000',store.digest(self.binary),limit=100)['items']
            source_id=next(x['id'] for x in items if x['form']=='lexical_csharp')
            native_id=next(x['id'] for x in items if x['form']=='native_direct_bl')
            associate_call_claims(self.reader,self.writer,source_id,native_id,'MCP test')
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
                    chunks=[]; cursor=0
                    while cursor is not None:
                        response=await session.call_tool('selected_method_source',{'observation_id':self.ids['rewind_csharp'],'offset':cursor,'limit':17})
                        self.assertFalse(response.isError,response.content)
                        part=response.structuredContent or json.loads(response.content[0].text)
                        chunks.append(part['content']); cursor=part['next_offset']
                    source_row=self.reader.observation(self.ids['rewind_csharp'])['data']
                    self.assertEqual(''.join(chunks),source_row['source'][slice(*source_row['body_span'])])
                    self.assertTrue((await session.call_tool('selected_method_source',{'observation_id':self.ids['disassembly']})).isError)
                    response=await session.call_tool('compare_source_native_call_sites',{'source_observation_ids':[self.ids['rewind_csharp']],'native_observation_id':self.ids['disassembly'],'callee':'GetFlag','native_target':'0x1008'})
                    self.assertFalse(response.isError,response.content)
                    result=response.structuredContent or json.loads(response.content[0].text)
                    self.assertEqual(result['source_versions'][0]['lexical_site_count'],2)
                    self.assertEqual(result['native']['direct_bl_site_count'],1)
                    response=await session.call_tool('call_claims',{'entity_id':'native:0x1000','binary_sha256':store.digest(self.binary),'limit':2})
                    self.assertFalse(response.isError,response.content)
                    result=response.structuredContent or json.loads(response.content[0].text)
                    self.assertEqual(len(result['items']),2)
                    self.assertEqual(result['next_offset'],2)
                    response=await session.call_tool('call_claim',{'claim_id':result['items'][0]['id']})
                    self.assertFalse(response.isError,response.content)
                    detail=response.structuredContent or json.loads(response.content[0].text)
                    self.assertIn('arguments',detail['claim']['value'])
                    response=await session.call_tool('call_associations',{'entity_id':'native:0x1000','binary_sha256':store.digest(self.binary)})
                    self.assertFalse(response.isError,response.content)
                    associations=response.structuredContent or json.loads(response.content[0].text)
                    self.assertEqual(len(associations['items']),1)
                    self.assertEqual(associations['items'][0]['value']['status'],'candidate')
                    self.assertEqual(associations['items'][0]['basis']['reason'],'MCP test')
                    response=await session.call_tool('call_evidence_context',{'entity_id':'native:0x1000','binary_sha256':store.digest(self.binary),'callee':'GetFlag','native_target':'0x1008'})
                    self.assertFalse(response.isError,response.content)
                    context=response.structuredContent or json.loads(response.content[0].text)
                    self.assertEqual(len(context['sections']['source']['items']),2)
                    self.assertEqual(len(context['sections']['native']['items']),1)
        asyncio.run(run())

if __name__=='__main__': unittest.main()
