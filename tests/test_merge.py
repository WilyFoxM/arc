import asyncio
import json
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from arc.core import Entity, Observation, Snapshot
from arc.core.sqlite import SQLiteEvidenceReader, SQLiteEvidenceWriter
from arc.merge import compare_native_instructions, compare_native_instruction_page, index_instruction_claims, inspect_instruction_claims
from arc.store import connect


class MergeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.path=Path(self.tmp.name)/'w.sqlite'
        self.db=connect(self.path); self.writer=SQLiteEvidenceWriter(self.db)
        with self.db:
            self.writer.entity(Entity('native:0x1000','method','native_address'))
            self.writer.entity(Entity('native:0x2000','other','native_address'))
            cap=self.writer.snapshot(Snapshot('capstone',None,'5',{'address':'0x1000'}))
            # Set the input hash as a real capstone snapshot would.
            self.db.execute('update snapshots set input_sha256=? where id=?',('a'*64,cap))
            gh=self.writer.snapshot(Snapshot('ghidra',None,'12',{'address_offset':0x100000,'executable_sha256':'a'*64},['boundary unverified']))
            alt=self.writer.snapshot(Snapshot('ghidra',None,'12',{'address_offset':0x100000,'executable_sha256':'b'*64}))
            self.writer.observation(Observation(cap,'native:0x1000','disassembly',{'address_mapping_status':'elf_program_headers','byte_match_status':'read_from_binary','decode_complete':True,'instructions':[{'address':'0x1000','bytes':'01020304'},{'address':'0x1004','bytes':'05060708'}]}))
            self.cap=self.db.execute('select last_insert_rowid()').fetchone()[0]
            self.writer.observation(Observation(gh,'native:0x1000','ghidra',{'verification':{'address_mapping_status':'byte_verified','byte_match_status':'matched'},'instructions':[{'address':'101000','bytes':'01020304'},{'address':'101004','bytes':'ffffffff'}]}))
            self.gh=self.db.execute('select last_insert_rowid()').fetchone()[0]
            self.writer.observation(Observation(alt,'native:0x1000','ghidra',{'verification':{'address_mapping_status':'byte_verified','byte_match_status':'matched'},'instructions':[{'address':'101000','bytes':'01020304'}]}))
            self.other_hash=self.db.execute('select last_insert_rowid()').fetchone()[0]
            self.writer.observation(Observation(gh,'native:0x2000','ghidra',{'verification':{'address_mapping_status':'byte_verified','byte_match_status':'matched'},'instructions':[{'address':'102000','bytes':'01020304'}]}))
            self.other_entity=self.db.execute('select last_insert_rowid()').fetchone()[0]
        self.reader=SQLiteEvidenceReader(self.db)

    def tearDown(self): self.db.close(); self.tmp.cleanup()

    def test_compare_normalizes_and_reports_differences_without_identity_claim(self):
        result=compare_native_instructions(self.reader,'native:0x1000',[self.cap,self.gh,self.other_hash])
        pair=result['comparisons'][0]
        self.assertEqual((pair['match_count'],pair['mismatch_count']),(1,1))
        page=compare_native_instruction_page(self.reader,'native:0x1000',[self.cap,self.gh])
        self.assertEqual(page['items'][0]['left']['original_address'],'0x1000')
        self.assertEqual(page['items'][0]['right']['original_address'],'101000')
        self.assertEqual(pair['samples'][0]['elf_va'],'0x1004')
        self.assertEqual(result['comparisons'][1]['reason'],'binary_sha256_mismatch')
        self.assertEqual(result['sources'][1]['provenance_tool'],'get_observations')
        self.assertIn('does not confirm',result['notice'])
        limited=compare_native_instructions(self.reader,'native:0x1000',[self.cap,self.gh],1)
        self.assertTrue(limited['comparisons'][0]['truncated'])
        self.assertEqual(limited['comparisons'][0]['mismatch_count'],0)
        for ids in ([self.cap,self.other_entity],[self.cap,self.cap],[self.cap,999]):
            with self.assertRaises(ValueError): compare_native_instructions(self.reader,'native:0x1000',ids)

    def test_large_comparison_and_detail_pages_are_bounded(self):
        class Reader:
            def entity(self, e): return {'id':e}
            def observation(self, i):
                return {'id':i,'entity_id':'native:0x1000','snapshot_id':str(i),'source':'capstone',
                        'kind':'disassembly','input_sha256':'a'*64,'options':{},
                        'limitations':['x'*100000], 'data':{'address_mapping_status':'elf_program_headers',
                        'byte_match_status':'read_from_binary','instructions':[
                            {'address':hex(0x1000+4*j),'bytes':'c0035fd6'} for j in range(1000)]}}
        reader=Reader(); result=compare_native_instructions(reader,'native:0x1000',list(range(10)),1000)
        self.assertEqual(len(result['comparisons']),45)
        self.assertEqual(result['comparisons'][0]['match_count'],1000)
        self.assertLessEqual(len(json.dumps(result).encode()),65536)
        ids=[]; offset=0
        while offset is not None:
            page=compare_native_instruction_page(reader,'native:0x1000',[0,1],offset=offset,limit=100,instruction_limit=1000)
            self.assertLessEqual(len(json.dumps(page).encode()),65536)
            ids.extend(item['left']['instruction_index'] for item in page['items']); offset=page['next_offset']
        self.assertEqual(ids,list(range(1000)))

    def test_legacy_or_unverified_ghidra_mapping_rejected(self):
        row=self.db.execute('select data from observations where id=?',(self.gh,)).fetchone()
        data=json.loads(row[0]); data.pop('verification')
        with self.db: self.db.execute('update observations set data=? where id=?',(json.dumps(data),self.gh))
        with self.assertRaises(ValueError): compare_native_instructions(self.reader,'native:0x1000',[self.cap,self.gh])

    def test_mcp_comparison(self):
        async def run():
            async with stdio_client(StdioServerParameters(command=sys.executable,args=['-m','arc','serve',str(self.path)])) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    response=await session.call_tool('compare_native_evidence',{'entity_id':'native:0x1000','observation_ids':[self.cap,self.gh]})
                    self.assertFalse(response.isError,response.content)
                    result=response.structuredContent or json.loads(response.content[0].text)
                    self.assertEqual(result['comparisons'][0]['mismatch_count'],1)
                    response=await session.call_tool('compare_native_evidence_page',{'entity_id':'native:0x1000','observation_ids':[self.cap,self.gh],'category':'mismatches'})
                    self.assertFalse(response.isError,response.content)
                    page=response.structuredContent or json.loads(response.content[0].text)
                    self.assertEqual(page['items'][0]['elf_va'],'0x1004')
        asyncio.run(run())

    def test_claims_preserve_alternatives_and_are_idempotent(self):
        with self.db:
            result=index_instruction_claims(self.reader,self.writer,'native:0x1000',[self.cap,self.gh])
            self.assertEqual((result['added'],result['already_present']),(4,0))
            again=index_instruction_claims(self.reader,self.writer,'native:0x1000',[self.gh,self.cap])
            self.assertEqual((again['added'],again['already_present']),(0,4))
        equal=inspect_instruction_claims(self.reader,'native:0x1000','1000','a'*64)
        self.assertEqual(equal['status'],'one_observed_value')
        self.assertEqual(len(equal['alternatives'][0]['claims']),2)
        conflict=inspect_instruction_claims(self.reader,'native:0x1000','0x1004','a'*64)
        self.assertEqual(conflict['status'],'different_observed_values')
        self.assertEqual({a['value']['bytes'] for a in conflict['alternatives']},{'05060708','ffffffff'})
        for alternative in conflict['alternatives']:
            claim=alternative['claims'][0]
            self.assertEqual(claim['basis']['value_pointer'],'/instructions/1/bytes')
            self.assertTrue(claim['source'] in ('capstone','ghidra'))
            self.assertEqual(claim['binary_sha256'],'a'*64)
        limited=inspect_instruction_claims(self.reader,'native:0x1000','0x1004','a'*64,1)
        self.assertTrue(limited['truncated']); self.assertFalse(limited['complete_for_query'])
        self.assertEqual(limited['status'],'one_observed_value')
        self.assertEqual(inspect_instruction_claims(self.reader,'native:0x1000','1004','b'*64)['status'],'no_claims')
        with self.db:
            other=index_instruction_claims(self.reader,self.writer,'native:0x1000',[self.other_hash])
            self.assertEqual(other['added'],1)
        self.assertEqual(len(inspect_instruction_claims(self.reader,'native:0x1000','1000','a'*64)['alternatives'][0]['claims']),2)
        self.assertEqual(len(inspect_instruction_claims(self.reader,'native:0x1000','1000','b'*64)['alternatives'][0]['claims']),1)

    def test_claim_index_validates_whole_selection_before_writes(self):
        with self.assertRaises(ValueError):
            with self.db: index_instruction_claims(self.reader,self.writer,'native:0x1000',[self.cap,self.other_entity])
        self.assertEqual(self.db.execute('select count(*) from claims').fetchone()[0],0)
        with self.db: index_instruction_claims(self.reader,self.writer,'native:0x1000',[self.cap],1)
        self.assertEqual(self.db.execute('select count(*) from claims').fetchone()[0],1)
        self.assertEqual(inspect_instruction_claims(self.reader,'native:0x1000','1004','a'*64)['status'],'no_claims')
        with self.db:
            second=index_instruction_claims(self.reader,self.writer,'native:0x1000',[self.cap],1,1)
            self.assertEqual(second['added'],1)
            self.assertEqual(second['sources'][0]['instruction_offset'],1)
            self.assertIsNone(second['sources'][0]['next_instruction_offset'])
            self.assertTrue(second['sources'][0]['truncated'])
        self.assertEqual(inspect_instruction_claims(self.reader,'native:0x1000','1004','a'*64)['status'],'one_observed_value')

    def test_mcp_inspects_indexed_claims(self):
        with self.db: index_instruction_claims(self.reader,self.writer,'native:0x1000',[self.cap,self.gh])
        async def run():
            async with stdio_client(StdioServerParameters(command=sys.executable,args=['-m','arc','serve',str(self.path)])) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    response=await session.call_tool('instruction_claims',{'entity_id':'native:0x1000','address':'0x1004','binary_sha256':'a'*64})
                    self.assertFalse(response.isError,response.content)
                    result=response.structuredContent or json.loads(response.content[0].text)
                    self.assertEqual(result['status'],'different_observed_values')
        asyncio.run(run())

if __name__=='__main__': unittest.main()
