import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from arc.bridge.source_tree import import_tree
from arc.check.roslyn_tree import check_tree
from arc.store import connect

DOTNET=os.environ.get('ARC_TEST_DOTNET') or shutil.which('dotnet')

@unittest.skipUnless(DOTNET,'set ARC_TEST_DOTNET')
class TreeCheckTests(unittest.TestCase):
    def test_grouped_compilation_diagnostics_and_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'src'; refs=Path(tmp)/'refs'; refs.mkdir()
            (root/'Good').mkdir(parents=True); (root/'Bad').mkdir()
            (root/'Good'/'A.cs').write_text('public class A { public int Get() { return 1; } }')
            (root/'Bad'/'B.cs').write_text('public class B { public int Get() { return "bad"; } }')
            db=connect(Path(tmp)/'db.sqlite')
            try:
                import_tree(db,root)
                report=check_tree(db,root,DOTNET,refs)
                self.assertEqual(report['results'],{'compiler_failed':1,'compiled':1})
                row=db.execute("select data from observations where kind='assembly_compile_check' and location='Bad'").fetchone()
                data=json.loads(row['data']); self.assertEqual(data['result'],'compiler_failed')
                self.assertIn('CS0029',[d['ruleId'] for d in data['diagnostics']])
                diagnostic=next(d for d in data['diagnostics'] if d['ruleId']=='CS0029')
                uri=diagnostic['locations'][0]['physicalLocation']['artifactLocation']['uri']
                self.assertTrue(uri.startswith('arc-observation:'),uri)
                repeated=check_tree(db,root,DOTNET,refs)
                self.assertEqual(repeated['results'],{'compiled':1,'compiler_failed':1})
                self.assertEqual(repeated['reused'],2)
                self.assertEqual({x['snapshot_id'] for x in repeated['checks']},{x['snapshot_id'] for x in report['checks']})
            finally: db.close()
