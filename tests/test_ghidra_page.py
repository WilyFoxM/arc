import json
import tempfile
import unittest
from pathlib import Path
from test_il2cpp_scan import elf, pe
from arc.bridge.ghidra_page import import_page
from arc.bridge.il2cpp_scan import sha
from arc.store import connect


class GhidraPageTests(unittest.TestCase):
    def test_pe_and_elf_bytes_pagination_and_rejection(self):
        for raw,base,entry,code,space in ((bytes(pe()),'180000000','180002000','c3','pe_rva'),
                                          (bytes(elf()),'101000','102000','c0035fd6','elf_va')):
            with self.subTest(space=space), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp); binary=root/'binary';binary.write_bytes(raw); page=root/'page.json'
                data={'schema':'arc.ghidra-function-page.v1','version':'test','program':{'executable_sha256':sha(raw),'image_base':base},
                    'offset':0,'limit':1,'emitted':1,'next_offset':1,'max_instructions':1,
                    'functions':[{'address':entry,'name':'f','instructions_truncated':True,
                                  'instructions':[{'address':entry,'text':'ret','bytes':code,'references':[]}]}]}
                page.write_text(json.dumps(data)); db=connect(root/'workspace.sqlite')
                try:
                    result=import_page(db,page,binary)
                    self.assertEqual(result['next_offset'],1)
                    obs=json.loads(db.execute("select data from observations where kind='ghidra_function_page'").fetchone()[0])
                    self.assertEqual((obs['entry'],obs['address_space'],obs['byte_verification'],obs['instructions_truncated']),('0x2000',space,'matched',True))
                    self.assertEqual(import_page(db,page,binary)['status'],'already_imported')
                    data['functions'][0]['instructions'][0]['bytes']='00'
                    page.write_text(json.dumps(data))
                    with self.assertRaises(ValueError): import_page(db,page,binary)
                finally: db.close()
