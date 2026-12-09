import unittest
from test_il2cpp_scan import elf
from arc.analysis_native_check import compare
from arc.bridge.il2cpp_scan import sha


class NativeComparisonTests(unittest.TestCase):
    def test_compare_evidence_and_mismatch(self):
        b=bytes(elf()); source={'version':'test','program':{'executable_sha256':sha(b)},'functions':[
            {'address':'2000','name':'seeded','instructions':[{'address':'2000','bytes':'c0035fd6','text':'ret'}]}]}
        report=compare(source,b,0,{'0x2000':[{'method_index':1}]},'manually seeded')
        self.assertEqual(report['counts'],{'bytes_match':1,'mnemonic_match':1})
        self.assertEqual(report['functions'][0]['entry_candidates'][0]['method_index'],1)
        source['functions'][0]['instructions'][0]['bytes']='00000000'
        self.assertEqual(compare(source,b,0)['counts'],{'byte_mismatch':1})
        source['program']['executable_sha256']='bad'
        with self.assertRaises(ValueError): compare(source,b,0)
