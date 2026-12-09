import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from arc.store import connect, entity, snapshot, observation, relation

class MCPTests(unittest.TestCase):
    def test_large_class_summary_and_native_context(self):
        async def run(path, ids):
            params=StdioServerParameters(command=sys.executable,args=['-m','arc','serve',str(path)])
            async with stdio_client(params) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    async def call(name,args):
                        result=await session.call_tool(name,args); self.assertFalse(result.isError,result.content)
                        return json.loads(result.content[0].text)
                    summary=await call('get_observations',{'ids':[ids['class']]})
                    self.assertLess(len(json.dumps(summary).encode()),5000)
                    self.assertEqual(summary['observations'][0]['data']['collection_counts']['methods'],3000)
                    self.assertEqual(summary['observations'][0]['options']['collection_counts']['references'],300)
                    first=await call('snapshot_options_page',{'observation_id':ids['class'],'limit':4000})
                    content=first['content']; cursor=first['next_offset']
                    while cursor is not None:
                        current=await call('snapshot_options_page',{'observation_id':ids['class'],'offset':cursor,'limit':4000})
                        content+=current['content']; cursor=current['next_offset']
                    self.assertEqual(len(json.loads(content)['options']['references']),300)
                    page=await call('class_methods_page',{'observation_id':ids['class'],'limit':3})
                    self.assertEqual((len(page['items']),page['next_offset']),(3,3))
                    context=await call('function_context',{'entity_id':'method'})
                    self.assertEqual(context['source_coverage']['metadata'],'observed')
                    self.assertEqual(context['candidate_links'][0]['kind'],'candidate_native_address')
                    self.assertEqual(next(o for o in context['observations'] if o['kind']=='native_entry_instruction')['location_space'],'pe_rva')
                    self.assertEqual(next(o for o in context['observations'] if o['kind']=='metadata_method_candidate')['location_space'],'metadata_method_index')
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'w.sqlite'
            with closing(connect(path)) as db:
                with db:
                    entity(db,'type','Type','metadata_type');entity(db,'method','Type.Run','metadata_method');entity(db,'addr','0x1000','binary_address')
                    cls=snapshot(db,'r2unity-classes',None,options={'references':[{'path':'x'*100,'sha256':'a'*64} for _ in range(300)]}); native=snapshot(db,'native-address-candidates',None,options={'address_space':'pe_rva'})
                    observation(db,cls,'type','r2unity_class',{'name':'Type','methods':[{'index':i,'name':'m'*100} for i in range(3000)]})
                    cid=db.execute('select last_insert_rowid()').fetchone()[0]
                    observation(db,native,'method','metadata_method_candidate',{'method':{'index':1}},'method_index:1')
                    observation(db,native,'addr','native_entry_instruction',{'address_space':'pe_rva','bytes':'c3'},'0x1000')
                    relation(db,native,'method','addr','candidate_native_address',{},'0x1000')
            asyncio.run(run(path,{'class':cid}))

    def test_ghidra_dataflow_graph(self):
        async def run(path,oid):
            params=StdioServerParameters(command=sys.executable,args=['-m','arc','serve',str(path)])
            async with stdio_client(params) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    async def call(args):
                        result=await session.call_tool('ghidra_pcode',args)
                        self.assertFalse(result.isError,result.content)
                        return json.loads(result.content[0].text)
                    graph=await call({'observation_id':oid,'varnode_id':5,'limit':1})
                    self.assertEqual(graph['total'],2); self.assertEqual(graph['items'][0]['opcode'],'INT_NEGATE')
                    self.assertEqual(graph['source']['verification']['byte_match_status'],'matched')
                    second=await call({'observation_id':oid,'varnode_id':5,'offset':graph['next_offset']})
                    self.assertEqual(second['items'][0]['opcode'],'STORE')
                    self.assertFalse(second['items'][0]['anchor_in_verified_instructions'])
                    block=await call({'observation_id':oid,'section':'blocks'})
                    self.assertEqual(block['items'][0]['id'],0)
                    filtered=await call({'observation_id':oid,'opcode':'store','address':'0x1004'})
                    self.assertEqual(filtered['total'],1)
                    checked=await call({'observation_id':oid,'anchor_verified':True})
                    self.assertEqual([x['opcode'] for x in checked['items']],['INT_NEGATE'])
                    unchecked=await call({'observation_id':oid,'anchor_verified':False})
                    self.assertEqual([x['opcode'] for x in unchecked['items']],['STORE'])
                    invalid=await session.call_tool('ghidra_pcode',{'observation_id':oid,'varnode_id':-2})
                    self.assertTrue(invalid.isError)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'w.sqlite'
            with closing(connect(path)) as db:
                with db:
                    entity(db,'native:0x1000','0x1000')
                    sid=snapshot(db,'ghidra',None)
                    graph={'verification':{'byte_match_status':'matched'},'verified_instruction_count':1,'outside_verified_instructions':1,
                           'blocks':[{'id':0,'successors':[]}],
                           'operations':[{'address':'1000','opcode':'INT_NEGATE','output':{'id':5},'inputs':[],'anchor_in_verified_instructions':True},
                                         {'address':'1004','opcode':'STORE','inputs':[{'id':5}],'anchor_in_verified_instructions':False}]}
                    observation(db,sid,'native:0x1000','ghidra_high_pcode',graph,'1000')
                    oid=db.execute('select last_insert_rowid()').fetchone()[0]
            asyncio.run(run(path,oid))

    def test_observation_paging(self):
        async def run(path, ids, original):
            params=StdioServerParameters(command=sys.executable,args=['-m','arc','serve',str(path)])
            async with stdio_client(params) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    async def call(args):
                        result=await session.call_tool('get_observation_page',args)
                        self.assertFalse(result.isError,result.content)
                        return json.loads(result.content[0].text)
                    for part in ('full','decompiled'):
                        offset=0; chunks=[]
                        while True:
                            page=await call({'id':ids['ghidra'],'part':part,'offset':offset,'limit':7})
                            chunks.append(page['content'])
                            self.assertEqual(page['unit'],'characters')
                            self.assertEqual(page['observation']['verification']['address_mapping_status'],'unverified_legacy_import')
                            if page['next_offset'] is None: break
                            offset=page['next_offset']
                        value=''.join(chunks)
                        self.assertEqual(json.loads(value) if part=='full' else value,original if part=='full' else original['decompiled'])
                    page=await call({'id':ids['ghidra'],'part':'instructions','limit':1,'address_start':'0x1004','address_end':'0x100c'})
                    self.assertEqual(page['unit'],'items'); self.assertEqual(page['total'],2)
                    self.assertEqual(page['content'][0]['address'],'1004'); self.assertEqual(page['next_offset'],1)
                    last=await call({'id':ids['ghidra'],'part':'instructions','offset':1,'limit':1,'address_start':'0x1004','address_end':'0x100c'})
                    self.assertEqual(last['content'][0]['address'],'1008'); self.assertIsNone(last['next_offset'])
                    dossier=await call({'id':ids['dossier'],'part':'instructions','address_start':'0x1004','address_end':'0x1008'})
                    self.assertEqual(dossier['format'],'assembly_text'); self.assertEqual(dossier['content'],['0x1004: b #0x2000'])
                    unsupported=await call({'id':ids['dossier'],'part':'decompiled'})
                    self.assertEqual(unsupported['part_status'],'unsupported')
                    invalid=await session.call_tool('get_observation_page',{'id':ids['ghidra'],'part':'instructions','limit':101})
                    self.assertTrue(invalid.isError)
        original={'instructions':[{'address':'1000'},{'address':'1004'},{'address':'1008'}], 'decompiled':'int привет() { return 1; }'}
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'w.sqlite'
            with closing(connect(path)) as db:
                with db:
                    entity(db,'native:0x1000','0x1000')
                    ghidra=snapshot(db,'ghidra',None); dossier=snapshot(db,'native-dossier',None)
                    observation(db,ghidra,'native:0x1000','ghidra',original,'1000')
                    gid=db.execute('select last_insert_rowid()').fetchone()[0]
                    observation(db,dossier,'native:0x1000','native_dossier',{'slice':{'assembly':['0x1000: nop','0x1004: b #0x2000']}},'0x1000')
                    did=db.execute('select last_insert_rowid()').fetchone()[0]
            asyncio.run(run(path,{'ghidra':gid,'dossier':did},original))

    def test_truncation_and_evidence_provenance(self):
        async def run(path, ids):
            params=StdioServerParameters(command=sys.executable,args=['-m','arc','serve',str(path)])
            async with stdio_client(params) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    async def call(name, arguments):
                        result=await session.call_tool(name, arguments)
                        self.assertFalse(result.isError, result.content)
                        return json.loads(result.content[0].text)

                    limited=await call('function_context',{'entity_id':'native:0x1000','limit':1})
                    self.assertTrue(limited['truncated'])
                    self.assertEqual([o['id'] for o in limited['observations']],[ids['legacy']])
                    self.assertEqual(limited['source_coverage']['metadata'],'unknown_truncated')
                    complete=await call('function_context',{'entity_id':'native:0x1000'})
                    self.assertEqual(complete['source_coverage']['metadata'],'observed')
                    old=next(o for o in complete['observations'] if o['id']==ids['legacy'])
                    self.assertEqual(old['verification']['address_mapping_status'],'unverified_legacy_import')
                    for part in ('summary','instructions','full'):
                        response=await call('get_observations',{'ids':[ids['legacy']],'part':part})
                        row=response['observations'][0]
                        self.assertEqual(row['location_space'],'ghidra')
                        self.assertEqual(row['verification'],old['verification'])
                        if part=='instructions': self.assertEqual(row['data']['verification'],old['verification'])
                    response=await call('get_observations',{'ids':[ids['dossier']],'part':'instructions'})
                    dossier=response['observations'][0]
                    self.assertEqual(dossier['location_space'],'elf_va')
                    self.assertEqual(dossier['data']['assembly_text'],['0x1000: b #0x2000 ; candidate'])
                    self.assertNotIn('instructions',dossier['data'])
                    response=await call('get_observations',{'ids':[ids['dossier']],'part':'decompiled'})
                    self.assertEqual(response['observations'][0]['part_status'],'unsupported')
                    self.assertIn('instructions',response['observations'][0]['available_parts'])
                    self.assertIsNone(response['observations'][0]['data'])
                    symbols=await call('symbols',{'text':'LegacySymbol'})
                    symbol=next(o for o in symbols['symbols'] if o['id']==ids['symbol'])
                    direct=(await call('get_observations',{'ids':[ids['symbol']],'part':'full'}))['observations'][0]
                    self.assertEqual(symbol['location_space'],direct['location_space'])
                    self.assertEqual(symbol['verification'],direct['verification'])
                    context=await call('function_context',{'entity_id':'metadata:method:2'})
                    by_id={o['id']:o for o in context['observations']}
                    self.assertEqual(by_id[ids['dossier']]['identity_status'],'unverified')
                    self.assertEqual(by_id[ids['ilspy']]['artifact_role'],'candidate')
                    self.assertEqual(by_id[ids['ilspy']]['attribution_status'],'unverified')
                    self.assertEqual(by_id[ids['ilspy']]['derived_from'],{'assembly_sha256':'abc'})
                    checked=await call('validate_evidence_references',{
                        'entity_id':'metadata:method:2','references':[{'kind':'method_index','id':2},
                            {'kind':'observation','id':ids['dossier']},{'kind':'observation','id':ids['legacy']}],
                        'packet_observation_ids':[ids['dossier']], 'packet_relation_ids':[x['id'] for x in context['candidate_links']],
                        'packet_method_indices':[2], 'packet_pcode_operations':[]})
                    self.assertTrue(checked['references'][0]['valid'])
                    self.assertTrue(checked['references'][1]['valid'])
                    self.assertEqual(checked['references'][1]['scope'],'candidate_address')
                    self.assertIn('not_in_supplied_packet',checked['references'][2]['errors'])

        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'w.sqlite'
            with closing(connect(path)) as db:
                with db:
                    for eid in ('native:0x1000','native:0x2000','metadata:method:1','metadata:method:2'):
                        entity(db,eid,eid)
                    legacy=snapshot(db,'ghidra',None)
                    md=snapshot(db,'metadata',None)
                    dossier=snapshot(db,'native-dossier',None)
                    ilspy=snapshot(db,'ilspy',None,options={'artifact_role':'candidate','attribution_status':'unverified','derived_from':{'assembly_sha256':'abc'}})
                    observation(db,legacy,'native:0x1000','ghidra',{'instructions':[{'address':'1000'}]},'1000')
                    legacy_id=db.execute('select last_insert_rowid()').fetchone()[0]
                    observation(db,legacy,None,'symbol',{'name':'LegacySymbol'},'1000')
                    symbol_id=db.execute('select last_insert_rowid()').fetchone()[0]
                    observation(db,md,'metadata:method:2','metadata',{'name':'M'})
                    observation(db,dossier,'native:0x2000','native_dossier',{'identity_status':'unverified','slice':{'assembly':['0x1000: b #0x2000 ; candidate']},'fields':[]},'0x2000')
                    dossier_id=db.execute('select last_insert_rowid()').fetchone()[0]
                    observation(db,ilspy,'metadata:method:2','ilspy_text','candidate code')
                    ilspy_id=db.execute('select last_insert_rowid()').fetchone()[0]
                    relation(db,md,'metadata:method:1','native:0x1000','candidate_address')
                    relation(db,md,'metadata:method:2','native:0x1000','candidate_address')
                    relation(db,md,'metadata:method:2','native:0x2000','candidate_address')
            asyncio.run(run(path,{'legacy':legacy_id,'dossier':dossier_id,'ilspy':ilspy_id,'symbol':symbol_id}))
            with closing(connect(path,readonly=True)) as db:
                stored=json.loads(db.execute('SELECT data FROM observations WHERE id=?',(legacy_id,)).fetchone()[0])
                self.assertNotIn('verification',stored)

    def test_stdio_readonly(self):
        async def run(path):
            params=StdioServerParameters(command=sys.executable,args=['-m','arc','serve',str(path)])
            async with stdio_client(params) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    names={x.name for x in (await session.list_tools()).tools}
                    self.assertTrue({'search_functions','function_context','relations','symbols','sql_readonly'} <= names)
                    found=await session.call_tool('search_functions',{'text':'Example'})
                    self.assertFalse(found.isError); self.assertIn('metadata:method:1',str(found.content))
                    native=await session.call_tool('function_context',{'entity_id':'native:0x1000'})
                    context=json.loads(native.content[0].text)
                    self.assertEqual(len(context['candidate_links']),2)
                    self.assertEqual({o['entity_id'] for o in context['observations']},{'native:0x1000','metadata:method:1','metadata:method:2'})
                    self.assertEqual(context['source_coverage']['metadata'],'observed')
                    self.assertNotIn('data',context['observations'][0])
                    alias=await session.call_tool('search_functions',{'text':'GhidraAlias'})
                    self.assertIn('GhidraAlias',alias.content[0].text)
                    detailed=await session.call_tool('get_observations',{'ids':[context['observations'][-1]['id']],'part':'instructions'})
                    self.assertFalse(detailed.isError)
                    result=await session.call_tool('sql_readonly',{'sql':"SELECT value FROM json_each('[1,2]')"})
                    self.assertEqual(json.loads(result.content[0].text)['rows'],[{'value':1},{'value':2}])
                    for sql in ('DELETE FROM entities',"ATTACH DATABASE ':memory:' AS other",'PRAGMA writable_schema=ON'):
                        bad=await session.call_tool('sql_readonly',{'sql':sql})
                        self.assertTrue(bad.isError)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'w.sqlite'
            with closing(connect(path)) as db:
                with db:
                    entity(db,'metadata:method:1','Example'); entity(db,'metadata:method:2','Example2'); entity(db,'native:0x1000','0x1000')
                    sid=snapshot(db,'metadata',None)
                    observation(db,sid,'metadata:method:1','metadata',{'name':'Example'})
                    observation(db,sid,'metadata:method:2','metadata',{'name':'Example2'})
                    observation(db,sid,'native:0x1000','ghidra',{'name':'GhidraAlias','instructions':[{'address':'1000'}],'decompiled':'large raw text'})
                    relation(db,sid,'metadata:method:1','native:0x1000','candidate_address'); relation(db,sid,'metadata:method:2','native:0x1000','candidate_address')
            asyncio.run(run(path))
if __name__=='__main__': unittest.main()
