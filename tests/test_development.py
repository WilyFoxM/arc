import asyncio
import json
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from arc.analysis import instruction_cfg, method_packet
from arc.evidence import assess_agent_result, validate_response_format, validate_references
from arc.bridge.capstone import capstone_operand
from arc.store import connect, entity, observation, relation, snapshot


class DevelopmentTests(unittest.TestCase):
    def test_selected_usage_and_reference_via_mcp(self):
        async def run(path, dossier, link):
            async with stdio_client(StdioServerParameters(command=sys.executable,args=['-m','arc','serve',str(path)])) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    async def call(name,args):
                        result=await session.call_tool(name,args)
                        self.assertFalse(result.isError,result.content)
                        return json.loads(result.content[0].text)
                    found=await call('search_dossier_usages',{'observation_id':dossier,'text':'SYNTHETIC'})
                    self.assertEqual(found['total'],1)
                    self.assertEqual(found['items'][0]['slot'],'0x2000')
                    args={'entity_id':'metadata:method:1','observation_ids':[dossier], 'relation_ids':[link],
                          'usage_selections':[{'id':dossier,'slot':'0x2000'}]}
                    packet=await call('method_evidence_packet',args)
                    usages=packet['observations'][0]['data']['usages']
                    self.assertEqual(usages['0x2000']['value'],'Synthetic example')
                    self.assertEqual(len(usages),1)
                    self.assertEqual(packet['observations'][0]['selection']['usage_total'],2)
                    manifest=packet['manifest']
                    validate={'entity_id':'metadata:method:1', 'references':[{'kind':'dossier_usage','id':dossier,'slot':'0x2000'}],
                              **{'packet_'+k:v for k,v in manifest.items()}}
                    checked=await call('validate_evidence_references',validate)
                    self.assertTrue(checked['all_valid'])
                    self.assertEqual(checked['references'][0]['usage_status'],'unverified_dossier_annotation')
                    validate['references'][0]['slot']='0x1234'
                    checked=await call('validate_evidence_references',validate)
                    self.assertIn('usage_not_in_supplied_packet',checked['references'][0]['errors'])
                    validate['packet_relation_ids']=[]
                    checked=await call('validate_evidence_references',validate)
                    self.assertIn('candidate_link_not_in_supplied_packet',checked['references'][0]['errors'])
                    args['usage_selections'][0]['slot']='0xmissing'
                    bad=await session.call_tool('method_evidence_packet',args)
                    self.assertTrue(bad.isError)
                    del args['usage_selections']
                    packet=await call('method_evidence_packet',args)
                    self.assertEqual(packet['manifest']['usage_entries'],[])
                    self.assertEqual(packet['observations'][0]['data']['usages'],{})
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'test.sqlite'
            with closing(connect(path)) as db:
                with db:
                    entity(db,'metadata:method:1','M'); entity(db,'native:0x1000','0x1000')
                    sid=snapshot(db,'native-dossier',None,limitations=['unverified'])
                    relation(db,sid,'metadata:method:1','native:0x1000','candidate_address')
                    link=db.execute('select last_insert_rowid()').fetchone()[0]
                    observation(db,sid,'native:0x1000','native_dossier',{'fields':[],'usages':{'0x2000':{'kind':5,'value':'Synthetic example'},'0x1234':{'value':'other'}}})
                    dossier=db.execute('select last_insert_rowid()').fetchone()[0]
            asyncio.run(run(path,dossier,link))

    def test_cfg_external_branch_before_throw_and_negative_cases(self):
        f={'address':'1000','instructions':[
            {'address':'1000','bytes':'00000000','text':'cbz x0, 0x1010'},
            {'address':'1004','bytes':'00000000','text':'b 0x2000'},
            {'address':'1008','bytes':'00000000','text':'b 0x3000'},
            {'address':'1010','bytes':'00000000','text':'ret'}],
           'references':[{'from':'1000','to':'1010','type':'CONDITIONAL_JUMP'},
                         {'from':'1004','to':'2000','type':'UNCONDITIONAL_JUMP'},
                         {'from':'1008','to':'3000','type':'UNCONDITIONAL_JUMP'}]}
        cfg=instruction_cfg(f)
        self.assertEqual([(x['from'],x['to']) for x in cfg['tail_call_hypotheses']],[('0x1004','0x2000')])
        self.assertNotIn('0x1008',cfg['reachable_addresses'])
        f['references'][1]['to']='1010'
        self.assertEqual(instruction_cfg(f)['tail_call_hypotheses'],[])

    def test_capstone_float(self):
        import capstone
        cs=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM); cs.detail=True
        ins=next(cs.disasm(bytes.fromhex('01106e1e'),0x1000))
        operand=capstone_operand(ins,ins.operands[1])
        self.assertEqual(operand['floating_point']['value'],1.0)
        self.assertEqual(operand['floating_point']['source'],'capstone_operand_fp')
        self.assertIsNone(operand['floating_point']['encoded_bits'])

    def test_packet_and_independent_assessments_via_mcp(self):
        async def run(path, ids):
            async with stdio_client(StdioServerParameters(command=sys.executable,args=['-m','arc','serve',str(path)])) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    async def call(name,args):
                        result=await session.call_tool(name,args)
                        self.assertFalse(result.isError,result.content)
                        return json.loads(result.content[0].text)
                    cfg=await call('instruction_control_flow',{'observation_id':ids['ghidra']})
                    self.assertEqual(cfg['control_flow']['tail_call_hypotheses'][0]['to'],'0x2000')
                    packet=await call('method_evidence_packet',{'entity_id':'metadata:method:1','observation_ids':[ids['ghidra'],ids['high']], 'relation_ids':[ids['link']], 'instruction_limit':1})
                    self.assertTrue(packet['observations'][0]['selection']['truncated'])
                    self.assertTrue(packet['observations'][0]['data']['control_flow']['truncated'])
                    manifest=packet['manifest']
                    self.assertEqual(len(manifest['pcode_operations']),1)
                    ref={'kind':'pcode_operation',**manifest['pcode_operations'][0]}
                    args={'entity_id':'metadata:method:1','finish_reason':'stop','content':'{"candidate":"x"}', 'required_fields':['candidate'], 'references':[ref],
                          **{'packet_'+k:v for k,v in manifest.items()},'assessments':{'compilation':{'status':'failed','evidence':'CS0019'},'behavior':{'status':'not_evaluated','evidence':''}}}
                    result=await call('assess_agent_response',args)
                    self.assertEqual(result['axes']['format']['status'],'passed')
                    self.assertEqual(result['axes']['references']['status'],'passed')
                    self.assertEqual(result['axes']['compilation']['status'],'failed')
                    self.assertEqual(result['axes']['explanation']['status'],'not_evaluated')
                    self.assertEqual(result['overall_acceptance'],'not_decided')
                    bad=await session.call_tool('method_evidence_packet',{'entity_id':'metadata:method:1','observation_ids':[ids['high']],'relation_ids':[]})
                    self.assertTrue(bad.isError)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'test.sqlite'
            with closing(connect(path)) as db:
                with db:
                    entity(db,'metadata:method:1','M'); entity(db,'native:0x1000','0x1000')
                    sid=snapshot(db,'ghidra',None)
                    relation(db,sid,'metadata:method:1','native:0x1000','candidate_address')
                    link=db.execute('select last_insert_rowid()').fetchone()[0]
                    f={'address':'1000','instructions':[{'address':'1000','bytes':'00000000','text':'b 0x2000'}, {'address':'1004','bytes':'00000000','text':'ret'}], 'references':[{'from':'1000','to':'2000','type':'UNCONDITIONAL_JUMP'}]}
                    observation(db,sid,'native:0x1000','ghidra',f,'1000')
                    gid=db.execute('select last_insert_rowid()').fetchone()[0]
                    high={'operations':[{'address':'1000','time':1,'opcode':'BRANCH','inputs':[], 'anchor_in_verified_instructions':True}, {'address':'2000','time':2,'opcode':'BRANCH','inputs':[], 'anchor_in_verified_instructions':False}]}
                    observation(db,sid,'native:0x1000','ghidra_high_pcode',high,'1000')
                    hid=db.execute('select last_insert_rowid()').fetchone()[0]
            asyncio.run(run(path,{'link':link,'ghidra':gid,'high':hid}))

if __name__=='__main__': unittest.main()
