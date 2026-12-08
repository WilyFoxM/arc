import asyncio
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
import capstone
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from arc import store
from arc.bridge.capstone import capstone_operand
from arc.core import Entity, Observation, Snapshot
from arc.core.sqlite import SQLiteEvidenceReader, SQLiteEvidenceWriter
from arc.merge import trace_call_result, explore_call_result, trace_memory_chain


def disassembly(hex_bytes):
    cs=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM); cs.detail=True
    return [{'address':hex(i.address),'bytes':i.bytes.hex(),'mnemonic':i.mnemonic,'op_str':i.op_str,
             'groups':[i.group_name(x) for x in i.groups], 'writeback':i.writeback,
             'registers_written':[i.reg_name(x) for x in i.regs_access()[1]],
             'operands':[capstone_operand(i,o) for o in i.operands]} for i in cs.disasm(bytes.fromhex(hex_bytes),0x1000)]

# bl; mov w22,w0; cbnz w9; bl; and w2,w22,#1; bl; ret
CODE='02000094f603002a4900003502000094c202001202000094c0035fd6'

class NativeTraceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.path=Path(self.tmp.name)/'w.sqlite'
        self.db=store.connect(self.path); self.writer=SQLiteEvidenceWriter(self.db)
        with self.db:
            self.writer.entity(Entity('native:0x1000','native:0x1000','native_address'))
            sid=self.writer.snapshot(Snapshot('capstone',None,'5',{'architecture':'aarch64'}))
            self.db.execute('update snapshots set input_sha256=? where id=?',('a'*64,sid))
            self.writer.observation(Observation(sid,'native:0x1000','disassembly',{
                'instructions':disassembly(CODE),'address_mapping_status':'elf_program_headers',
                'byte_match_status':'read_from_binary'}))
        self.reader=SQLiteEvidenceReader(self.db)

    def tearDown(self): self.db.close(); self.tmp.cleanup()

    def test_dependency_has_explicit_assumptions_and_sources(self):
        result=trace_call_result(self.reader,1,'0x1000')
        self.assertEqual([x['kind'] for x in result['steps']],['assumed_call_result','copy','bit_and_immediate'])
        self.assertEqual(result['steps'][2]['source_value_id'],1)
        self.assertEqual(result['steps'][2]['immediate'],1)
        self.assertEqual(result['steps'][2]['basis']['basis_pointer'],'/instructions/4')
        self.assertEqual(result['conditional_edges'][0]['assumed_edge'],'fallthrough')
        self.assertEqual(result['call_uses'][-1]['basis']['elf_va'],'0x1014')
        self.assertEqual(result['call_uses'][-1]['argument_register_candidates'],[{'register':'x2','value_id':2}])
        self.assertIn('not verified reachability',result['notice'])

    def test_writes_control_flow_and_range_stop_propagation(self):
        row=self.reader.observation(1)
        class Reader:
            def observation(self, ident): return row
        tests=[('write',lambda d:d['instructions'][3].update(mnemonic='mov', groups=[], registers_written=['w22'], operands=[]),'no_tracked_registers'),
               ('jump',lambda d:d['instructions'][3].update(mnemonic='b.al',groups=['jump']),'control_transfer'),
               ('gap',lambda d:d['instructions'][3].update(address='0x1020'),'noncontiguous_instruction')]
        for name,change,reason in tests:
            with self.subTest(name=name):
                old=copy.deepcopy(row['data']); change(row['data'])
                result=trace_call_result(Reader(),1,'0x1000')
                self.assertEqual(result['stop_reason'],reason)
                self.assertFalse(any(c['basis']['elf_va']=='0x1014' and any(a['register']=='x2' for a in c['argument_register_candidates']) for c in result['call_uses']))
                row['data']=old
        self.assertEqual(trace_call_result(self.reader,1,'0x1000',1)['stop_reason'],'instruction_limit')
        with self.assertRaises(ValueError): trace_call_result(self.reader,1,'0x1004')

    def test_frame_and_link_register_aliases_overwrites_and_copies(self):
        row=self.reader.observation(1)
        class Reader:
            def observation(self, ident): return row
        # All examples are decoded by Capstone, including its fp/lr alias names.
        for alias,code in (
            ('fp','00040094fd03002a1d0080d2e2031d2a00008052fb070094c0035fd6'),
            ('lr','00040094fe03002a1e0080d2e2031e2a00008052fb070094c0035fd6')):
            with self.subTest(alias=alias, case='overwrite'):
                row['data']['instructions']=disassembly(code)
                self.assertEqual(row['data']['instructions'][2]['registers_written'],[alias])
                trace=trace_call_result(Reader(),1,'0x1000')
                self.assertFalse(any(arg['register']=='x2' for call in trace['call_uses']
                                     for arg in call['argument_register_candidates']))
        for alias,code in (
            ('fp','00040094fd0300aae2031daa00008052fb070094c0035fd6'),
            ('lr','00040094fe0300aae2031eaa00008052fb070094c0035fd6')):
            with self.subTest(alias=alias, case='copy'):
                row['data']['instructions']=disassembly(code)
                self.assertEqual(row['data']['instructions'][1]['operands'][0]['register'],alias)
                trace=trace_call_result(Reader(),1,'0x1000')
                self.assertEqual(trace['steps'][1]['destination_register'],alias)
                self.assertEqual(trace['steps'][2]['source_register'],alias)
                self.assertTrue(any(arg['register']=='x2' for call in trace['call_uses']
                                    for arg in call['argument_register_candidates']))

    def test_load_chain_tracks_addresses_without_inventing_values(self):
        row=self.reader.observation(1)
        class Reader:
            def observation(self, ident): return row
        row['data']['instructions']=disassembly('085840f9001940f9000100b4')
        result=trace_memory_chain(Reader(),1,'0x1000')
        self.assertEqual([x['kind'] for x in result['steps']],['selected_base_register','load64','load64'])
        self.assertEqual([x['offset_bytes'] for x in result['steps'][1:]],[0xb0,0x30])
        self.assertEqual(result['steps'][2]['base_value_id'],1)
        self.assertEqual(result['steps'][2]['basis']['basis_pointer'],'/instructions/1')
        self.assertEqual(result['stop_reason'],'branch_choice_required')
        self.assertIn('Loaded values, field identity',result['notice'])
        self.assertEqual(trace_memory_chain(Reader(),1,'0x1000',1)['stop_reason'],'instruction_limit')
        # A 32-bit overwrite of w8 also invalidates the previously loaded x8.
        row['data']['instructions']=disassembly('085840f908008052001940f9000100b4')
        result=trace_memory_chain(Reader(),1,'0x1000')
        self.assertEqual([x['kind'] for x in result['steps']],['selected_base_register','load64'])
        self.assertEqual(result['stop_reason'],'no_tracked_registers')
        row['data']['instructions']=disassembly('085840f9001940f9')
        row['data']['instructions'][0]['writeback']=True
        with self.assertRaises(ValueError): trace_memory_chain(Reader(),1,'0x1000')
        row['data']['instructions'][0]['writeback']=False
        row['data']['instructions'][0]['operands'][1]['memory']['index']='x1'
        with self.assertRaises(ValueError): trace_memory_chain(Reader(),1,'0x1000')

    def test_load_chain_selected_branches_and_transfer_registers(self):
        row=self.reader.observation(1)
        class Reader:
            def observation(self, ident): return row
        row['data']['instructions']=disassembly('085840f9001940f9400000b40200001402000094')
        undecided=trace_memory_chain(Reader(),1,'0x1000')
        self.assertEqual(undecided['stop_reason'],'branch_choice_required')
        self.assertIsNone(undecided['conditional_edges'][0]['assumed_edge'])
        for choice,target in (('fallthrough','0x100c'),('taken','0x1010')):
            with self.subTest(choice=choice):
                result=trace_memory_chain(Reader(),1,'0x1000',branch_choices={'0x1008':choice})
                self.assertEqual(result['stop_reason'],'control_transfer')
                self.assertEqual(result['conditional_edges'][0]['assumed_edge'],choice)
                self.assertEqual(result['control_transfer']['basis']['elf_va'],target)
                self.assertEqual(result['control_transfer']['candidate_argument_registers'],[{'register':'x0','value_id':2,'constraint_ids':[0]}])
                self.assertEqual(result['steps'][2]['base_value_id'],1)
                self.assertIn('branch is not necessarily a call',result['notice'])
        pending=trace_memory_chain(Reader(),1,'0x1000',branch_choices={'0x1010':'taken'})
        self.assertEqual(pending['unused_branch_choices'],['0x1010'])
        row['data']['instructions'][2]['operands'][-1]['immediate']=0x1004
        self.assertEqual(trace_memory_chain(Reader(),1,'0x1000',branch_choices={'0x1008':'taken'})['stop_reason'],'loop_detected')
        row['data']['instructions'][2]['operands'][-1]['immediate']=0x9000
        self.assertEqual(trace_memory_chain(Reader(),1,'0x1000',branch_choices={'0x1008':'taken'})['stop_reason'],'branch_target_outside_observation')
        row['data']['instructions'][2]['operands'][-1]['immediate']=None
        self.assertEqual(trace_memory_chain(Reader(),1,'0x1000',branch_choices={'0x1008':'taken'})['stop_reason'],'unresolved_branch_target')
        for choices in ({'0x1008':'maybe'},{'1008':'taken','0x1008':'fallthrough'}):
            with self.assertRaises(ValueError): trace_memory_chain(Reader(),1,'0x1000',branch_choices=choices)

    def test_zero_branch_constraints_and_direct_contradictions(self):
        row=self.reader.observation(1)
        class Reader:
            def observation(self, ident): return row
        row['data']['instructions']=disassembly('085840f9001940f9400000b4400000b50200001402000094')
        for choice,relation in (('taken','zero'),('fallthrough','nonzero')):
            result=trace_memory_chain(Reader(),1,'0x1000',branch_choices={'0x1008':choice})
            c=result['branch_constraints'][0]
            self.assertEqual((c['value_id'],c['width_bits'],c['relation']),(2,64,relation))
            self.assertEqual(c['basis']['basis_pointer'],'/instructions/2')
        result=trace_memory_chain(Reader(),1,'0x1000',branch_choices={'0x1008':'fallthrough','0x100c':'fallthrough'})
        self.assertEqual(result['stop_reason'],'contradictory_branch_constraints')
        self.assertIsNone(result['control_transfer'])
        self.assertEqual([x['relation'] for x in result['branch_constraints']],['nonzero','zero'])
        self.assertEqual(result['branch_constraints'][1]['contradicts_constraint_id'],0)
        # A check of a different register has no invented constraint or conflict.
        row['data']['instructions'][3]['operands'][0]['register']='x7'
        result=trace_memory_chain(Reader(),1,'0x1000',branch_choices={'0x1008':'fallthrough','0x100c':'fallthrough'})
        self.assertEqual(result['stop_reason'],'control_transfer')
        self.assertEqual(len(result['branch_constraints']),1)
        # Checks of w0 and x0 remain separate; no unsupported cross-width inference.
        row['data']['instructions'][3]['operands'][0]['register']='w0'
        result=trace_memory_chain(Reader(),1,'0x1000',branch_choices={'0x1008':'fallthrough','0x100c':'fallthrough'})
        self.assertEqual(result['stop_reason'],'control_transfer')
        self.assertEqual([x['width_bits'] for x in result['branch_constraints']],[64,32])

    def test_call_result_zero_constraints(self):
        row=self.reader.observation(1)
        class Reader:
            def observation(self, ident): return row
        row['data']['instructions']=disassembly('02000094400000b4400000b50200001402000094')
        result=trace_call_result(Reader(),1,'0x1000',branch_choices={'0x1004':'fallthrough','0x1008':'fallthrough'})
        self.assertEqual(result['stop_reason'],'contradictory_branch_constraints')
        self.assertEqual([x['relation'] for x in result['branch_constraints']],['nonzero','zero'])
        self.assertEqual(result['branch_constraints'][1]['contradicts_constraint_id'],0)
        exploration=explore_call_result(Reader(),1,'0x1000')
        self.assertTrue(exploration['search_exhausted'])
        self.assertEqual(exploration['contradictory_paths'],1)

    def test_mcp_memory_chain(self):
        row=self.reader.observation(1)
        row['data']['instructions']=disassembly('085840f9001940f9000100b4')
        with self.db:
            self.db.execute('update observations set data=? where id=1',(json.dumps(row['data']),))
        async def run():
            async with stdio_client(StdioServerParameters(command=sys.executable,args=['-m','arc','serve',str(self.path)])) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    response=await session.call_tool('trace_native_memory_chain',{'observation_id':1,'load_address':'0x1000'})
                    self.assertFalse(response.isError,response.content)
                    result=response.structuredContent or json.loads(response.content[0].text)
                    self.assertEqual(result['steps'][2]['offset_bytes'],48)
                    response=await session.call_tool('trace_native_memory_chain',{'observation_id':1,'load_address':'0x1000','branch_choices':{'0x1008':'fallthrough'}})
                    self.assertFalse(response.isError,response.content)
                    result=response.structuredContent or json.loads(response.content[0].text)
                    self.assertEqual(result['conditional_edges'][0]['assumed_edge'],'fallthrough')
        asyncio.run(run())

    def test_explicit_branch_selection_and_boundaries(self):
        # Redirect the selected conditional edge to the AND, skipping the earlier call.
        row=self.reader.observation(1)
        class Reader:
            def observation(self, ident): return row
        taken=trace_call_result(Reader(),1,'0x1000',branch_choices={'1008':'taken'})
        self.assertEqual(taken['conditional_edges'][0]['assumed_edge'],'taken')
        self.assertEqual(taken['conditional_edges'][0]['taken_target'],'0x1010')
        self.assertEqual(taken['conditional_edges'][0]['decision_source'],'explicit')
        self.assertEqual([x['elf_va'] for x in taken['intervening_calls']],['0x1014'])
        self.assertIn('x2',[x['register'] for x in taken['call_uses'][-1]['argument_register_candidates']])
        unchosen=trace_call_result(Reader(),1,'0x1000',branch_choices={'0x1008':'fallthrough','0x1020':'taken'})
        self.assertEqual(unchosen['unused_branch_choices'],['0x1020'])
        self.assertEqual(len(unchosen['intervening_calls']),2)
        row['data']['instructions'][2]['operands'][-1]['immediate']=0x1004
        self.assertEqual(trace_call_result(Reader(),1,'0x1000',branch_choices={'0x1008':'taken'})['stop_reason'],'loop_detected')
        row['data']['instructions'][2]['operands'][-1]['immediate']=0x9000
        self.assertEqual(trace_call_result(Reader(),1,'0x1000',branch_choices={'0x1008':'taken'})['stop_reason'],'branch_target_outside_observation')
        row['data']['instructions'][2]['operands'][-1]['immediate']=None
        self.assertEqual(trace_call_result(Reader(),1,'0x1000',branch_choices={'0x1008':'taken'})['stop_reason'],'unresolved_branch_target')
        for choices in ({'0x1008':'maybe'},{'1008':'taken','0x1008':'fallthrough'}):
            with self.assertRaises(ValueError): trace_call_result(Reader(),1,'0x1000',branch_choices=choices)

    def test_exploration_replays_choices_and_reports_limits(self):
        result=explore_call_result(self.reader,1,'0x1000','0x1014')
        self.assertTrue(result['search_exhausted']); self.assertEqual(len(result['paths']),2)
        self.assertEqual(result['trace_runs'],3)
        self.assertEqual({p['branch_choices']['0x1008'] for p in result['paths']},{'taken','fallthrough'})
        for path in result['paths']:
            trace=trace_call_result(self.reader,1,'0x1000',branch_choices=path['branch_choices'])
            selected=[x for x in trace['call_uses'] if x['basis']['elf_va']=='0x1014']
            self.assertEqual(path['matching_call_use_count'],len(selected))
            self.assertEqual(path['stop_reason'],trace['stop_reason'])
            self.assertEqual(path['matching_call_uses'][0]['basis_pointer'],'/instructions/5')
        limited=explore_call_result(self.reader,1,'0x1000',max_paths=1)
        self.assertFalse(limited['search_exhausted']); self.assertEqual(limited['frontier_count'],1)
        self.assertTrue(limited['limit_reached'])
        pending=explore_call_result(self.reader,1,'0x1000',max_runs=1)
        self.assertEqual(pending['paths'],[]); self.assertEqual(pending['frontier_count'],2)
        absent=explore_call_result(self.reader,1,'0x1000','0x9990')
        self.assertTrue(all(path['matching_call_use_count']==0 for path in absent['paths']))
        for args in ({'max_paths':0},{'max_runs':129},{'max_instructions':0}):
            with self.assertRaises(ValueError): explore_call_result(self.reader,1,'0x1000',**args)

    def test_mcp_trace(self):
        async def run():
            async with stdio_client(StdioServerParameters(command=sys.executable,args=['-m','arc','serve',str(self.path)])) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    response=await session.call_tool('trace_native_call_result',{'observation_id':1,'call_address':'0x1000'})
                    self.assertFalse(response.isError,response.content)
                    result=response.structuredContent or json.loads(response.content[0].text)
                    self.assertEqual(result['steps'][2]['kind'],'bit_and_immediate')
                    response=await session.call_tool('trace_native_call_result',{'observation_id':1,'call_address':'0x1000','branch_choices':{'0x1008':'taken'}})
                    self.assertFalse(response.isError,response.content)
                    result=response.structuredContent or json.loads(response.content[0].text)
                    self.assertEqual(result['conditional_edges'][0]['assumed_edge'],'taken')
                    response=await session.call_tool('explore_native_call_result',{'observation_id':1,'call_address':'0x1000','target_call_address':'0x1014'})
                    self.assertFalse(response.isError,response.content)
                    result=response.structuredContent or json.loads(response.content[0].text)
                    self.assertEqual(len(result['paths']),2)
        asyncio.run(run())

if __name__=='__main__': unittest.main()
