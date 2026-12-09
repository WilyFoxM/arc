import copy
import unittest
import tempfile
from pathlib import Path
import capstone
from arc.bridge.capstone import capstone_operand
from arc.core import Entity, Observation, Relation, Snapshot
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.analysis import method_packet
from arc.merge.load_compare import load_compare_return, _stack_restore
from arc.merge.load_compare_index import index_load_compare
from arc.store import connect

CODE='e00000b4081c40b9f65741a91f050071e0d79f1afd0742f8c0035fd6'


def row():
    cs=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM); cs.detail=True
    items=[{'address':hex(i.address),'bytes':i.bytes.hex(),'size':i.size,'mnemonic':i.mnemonic,'condition':i.cc,
            'writeback':i.writeback,'groups':[i.group_name(x) for x in i.groups],
            'registers_written':[i.reg_name(x) for x in i.regs_access()[1]],
            'operands':[capstone_operand(i,o) for o in i.operands]} for i in cs.disasm(bytes.fromhex(CODE),0x1000)]
    return {'id':7,'entity_id':'native:0x1000','snapshot_id':'snapshot','source':'capstone','kind':'disassembly',
            'input_sha256':'a'*64,'options':{'architecture':'aarch64'},'limitations':[],
            'data':{'instructions':items,'address_mapping_status':'elf_program_headers','byte_match_status':'read_from_binary','decode_complete':True}}


class Reader:
    def __init__(self,value): self.value=value
    def observation(self,ident): return self.value


class LoadCompareTests(unittest.TestCase):
    def test_signed_32_bit_and_null_edge(self):
        value=row(); result=load_compare_return(Reader(value),7,'0x1004')
        self.assertEqual(result['status'],'matched')
        self.assertEqual(result['expression']['comparison'],'signed')
        self.assertEqual(result['expression']['operator'],'gt')
        self.assertEqual(result['expression']['width_bits'],32)
        self.assertEqual(result['expression']['left'],{'kind':'memory_load','base_register':'x0','displacement':28,'width_bits':32})
        self.assertEqual(result['guard']['constraint'],'base_nonzero')
        value['data']['instructions'][4]['condition']=capstone.arm64_const.ARM64_CC_HI
        self.assertEqual(load_compare_return(Reader(value),7,'0x1004')['expression']['comparison'],'unsigned')

    def test_reject_clobber_branch_or_unrecognised_condition(self):
        for mutate in (
            lambda xs:xs[2].update(registers_written=['x8']),
            lambda xs:xs[2].update(mnemonic='bl'),
            lambda xs:xs[4].update(condition=0),
            lambda xs:xs[5].update(registers_written=['x0']),
            lambda xs:xs[3]['operands'][1].update(shift={'value':12}),
        ):
            value=copy.deepcopy(row()); mutate(value['data']['instructions'])
            self.assertEqual(load_compare_return(Reader(value),7,'0x1004')['status'],'not_matched')
        stack=row()['data']['instructions'][2]
        stack['registers_written']=['fp']
        self.assertFalse(_stack_restore(stack,{29}))

    def test_persisted_hypothesis_is_idempotent(self):
        value=row()
        with tempfile.TemporaryDirectory() as tmp:
            db=connect(Path(tmp)/'workspace.sqlite'); writer=SQLiteEvidenceWriter(db)
            try:
                with db:
                    writer.entity(Entity(value['entity_id'],value['entity_id'],'native_address'))
                    sid=writer.snapshot(Snapshot('capstone',None,version='5',options=value['options'],input_sha256='a'*64))
                    writer.observation(Observation(sid,value['entity_id'],'disassembly',value['data']))
                    first=index_load_compare(db,1,'0x1004')
                    self.assertEqual(first['status'],'indexed')
                    second=index_load_compare(db,1,'0x1004')
                    self.assertEqual((second['status'],second['snapshot_id']),('already_indexed',first['snapshot_id']))
                    self.assertEqual(index_load_compare(db,1,'0x1008')['status'],'not_matched')
                    self.assertEqual(db.execute("select count(*) from observations where kind='native_load_compare_candidate'").fetchone()[0],1)
                    writer.entity(Entity('metadata:method:1','method','metadata_method'))
                    writer.relation(Relation(sid,'metadata:method:1',value['entity_id'],'candidate_address',{}))
                    relation_id=db.execute('select last_insert_rowid()').fetchone()[0]
                    observation_id=db.execute("select id from observations where kind='native_load_compare_candidate'").fetchone()[0]
                    packet=method_packet(db,'metadata:method:1',[observation_id],[relation_id])
                    self.assertEqual(packet['observations'][0]['data']['expression']['comparison'],'signed')
            finally: db.close()
