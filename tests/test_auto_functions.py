import unittest
from test_il2cpp_scan import elf, pe
from arc.analysis_auto_functions import compare
from arc.bridge.il2cpp_scan import sha


class FunctionComparisonTests(unittest.TestCase):
    def test_pe_base_shared_address_and_unmatched(self):
        binary=bytes(pe()); report={'binary_sha256':sha(binary),'address_space':'pe_rva'}
        export={'program':{'executable_sha256':sha(binary),'image_base':'180000000','language':'x86:LE:64'},
                'functions':[{'entry':'180002000','name':'FUN_180002000','entry_instruction_present':False}]}
        mapping={'0x2000':[{'method_index':1},{'method_index':2}], '0x2001':[{'method_index':3}]}
        result=compare(export,binary,report,mapping,'complete')
        self.assertEqual(result['counts']['candidate_methods_matching_ghidra_entry'],2)
        self.assertEqual(result['counts']['matching_candidates_without_decoded_entry'],1)
        self.assertEqual(result['counts']['candidate_addresses_without_ghidra_entry'],1)
        self.assertEqual(len(result['samples']['matched_shared']),1)
        report['binary_sha256']='bad'
        with self.assertRaises(ValueError): compare(export,binary,report,mapping,'complete')

    def test_elf_rebased_address(self):
        binary=bytes(elf());report={'binary_sha256':sha(binary),'address_space':'elf_va'}
        export={'program':{'executable_sha256':sha(binary),'image_base':'101000'},'functions':[{'entry':'102000'}]}
        result=compare(export,binary,report,{'0x2000':[{'method_index':1}]},'complete')
        self.assertEqual(result['counts']['candidate_addresses_matching_ghidra_entry'],1)
