import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from deil.evidence import validate_references, validate_response_format
from deil.store import connect,entity,observation,relation,snapshot

class EvidenceReferenceTests(unittest.TestCase):
    def test_response_format_does_not_claim_correctness(self):
        incomplete=validate_response_format('length','', ['contract'])
        self.assertFalse(incomplete['format_valid'])
        self.assertEqual(incomplete['errors'],['finish_reason_not_stop','empty_content'])
        self.assertIn('json_not_object',validate_response_format('stop','null',[])['errors'])
        self.assertIn('invalid_json',validate_response_format('stop','{"x":NaN}',[])['errors'])
        self.assertIn('missing_required_fields',validate_response_format('stop','{}',['contract'])['errors'])
        result=validate_response_format('stop','{"candidate_csharp":"// only a comment"}',['candidate_csharp'])
        self.assertTrue(result['format_valid'])
        self.assertIn('not evidence',result['notice'])

    def test_scope_packet_and_typed_identifiers(self):
        with tempfile.TemporaryDirectory() as tmp:
            with closing(connect(Path(tmp)/'w.sqlite')) as db:
                with db:
                    for e in ('metadata:method:40581','metadata:method:40580','native:0x1000','native:0x2000'):
                        entity(db,e,e)
                    sid=snapshot(db,'test',None)
                    observation(db,sid,'metadata:method:40580','metadata',{})
                    wrong=db.execute('select last_insert_rowid()').fetchone()[0]
                    observation(db,sid,'metadata:method:40581','metadata',{})
                    right=db.execute('select last_insert_rowid()').fetchone()[0]
                    observation(db,sid,'native:0x1000','ghidra_high_pcode',{'operations':[{'address':'1004','time':6,'opcode':'STORE','anchor_in_verified_instructions':False}]})
                    graph=db.execute('select last_insert_rowid()').fetchone()[0]
                    relation(db,sid,'metadata:method:40581','native:0x1000','candidate_address')
                    link=db.execute('select last_insert_rowid()').fetchone()[0]
                    relation(db,sid,'native:0x1000','native:0x2000','call')
                    call=db.execute('select last_insert_rowid()').fetchone()[0]
                packet={'observation_ids':[right,graph],'relation_ids':[link,call],'method_indices':[40581],
                        'pcode_operations':[{'id':graph,'address':'1004','time':6}]}
                refs=[{'kind':'method_index','id':40581},{'kind':'observation','id':right},
                      {'kind':'observation','id':wrong},{'kind':'relation','id':link},
                      {'kind':'relation','id':call},{'kind':'pcode_operation','id':graph,'address':'0x1004','time':6},
                      {'kind':'pcode_operation','id':graph,'address':'0x1004','time':7}]
                result=validate_references(db,'metadata:method:40581',refs,packet)
                rows=result['references']; self.assertFalse(result['all_valid'])
                self.assertTrue(rows[0]['valid']); self.assertTrue(rows[1]['valid'])
                self.assertIn('not_in_supplied_packet',rows[2]['errors'])
                self.assertIn('observation_outside_selected_scope',rows[2]['errors'])
                self.assertEqual(rows[4]['scope'],'candidate_address'); self.assertEqual(rows[4]['via_candidate_relation_ids'],[link])
                self.assertTrue(rows[5]['valid']); self.assertFalse(rows[5]['anchor_in_verified_instructions'])
                self.assertIn('pcode_operation_not_unique_or_missing',rows[6]['errors'])
                self.assertIn('pcode_operation_not_in_supplied_packet',rows[6]['errors'])
                without_link=dict(packet,relation_ids=[])
                unlinked=validate_references(db,'metadata:method:40581',[{'kind':'observation','id':graph}],without_link)
                self.assertIn('candidate_link_not_in_supplied_packet',unlinked['references'][0]['errors'])
                packet['observation_ids'].append(wrong)
                row=validate_references(db,'metadata:method:40581',[{'kind':'observation','id':wrong}],packet)['references'][0]
                self.assertIn('observation_outside_selected_scope',row['errors'])
                self.assertFalse(validate_references(db,'metadata:method:40581',[],packet)['all_valid'])
                invalid=validate_references(db,'metadata:method:40581',[{'kind':'observation','id':True}],packet)
                self.assertIn('id_must_be_nonnegative_integer',invalid['references'][0]['errors'])
if __name__=='__main__': unittest.main()
