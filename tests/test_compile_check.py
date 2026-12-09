import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from arc import store
from arc.check import compile_check
from arc.core import Entity, Observation, Snapshot
from arc.core.sqlite import SQLiteEvidenceReader, SQLiteEvidenceWriter

DOTNET=os.environ.get('ARC_TEST_DOTNET') or shutil.which('dotnet')

@unittest.skipUnless(DOTNET,'set ARC_TEST_DOTNET to an installed dotnet SDK')
class CompileCheckTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.db=store.connect(Path(self.tmp.name)/'w.sqlite')
        self.writer=SQLiteEvidenceWriter(self.db); self.reader=SQLiteEvidenceReader(self.db)
        with self.db:
            self.writer.entity(Entity('method','method'))
            sid=self.writer.snapshot(Snapshot('rewind',None))
            for source in ('public class Good { public int Get() => 5; }',
                           'class Bad { void M() { int x = "foo"; } }',
                           'class Missing { UnknownType value; }'):
                self.writer.observation(Observation(sid,'method','rewind_csharp',{'source':source}))
            self.writer.observation(Observation(sid,'method','csharp_source',{'source':'public class Fixed { public int Get() => 5; }'}))

    def tearDown(self): self.db.close(); self.tmp.cleanup()

    def run_check(self, ident):
        with self.db: return compile_check(self.reader,self.writer,ident,DOTNET,langversion='9')

    def test_compile_success_errors_and_provenance(self):
        success=self.run_check(1); self.assertEqual(success['result'],'compiled')
        self.assertEqual(self.run_check(4)['result'],'compiled')
        invalid=self.run_check(2); self.assertEqual(invalid['result'],'compiler_failed')
        self.assertEqual(self.run_check(2)['snapshot_id'],invalid['snapshot_id'])
        row=self.db.execute('select id from observations where snapshot_id=?',(invalid['snapshot_id'],)).fetchone()
        report=self.reader.observation(row['id'])
        diagnostics=report['data']['diagnostics']
        self.assertIn('CS0029',[item['ruleId'] for item in diagnostics])
        self.assertEqual(diagnostics[0]['locations'][0]['physicalLocation']['artifactLocation']['uri'],'arc-observation:2')
        self.assertEqual(report['options']['source_observation_id'],2)
        self.assertTrue(report['options']['references'])
        self.assertEqual(report['options']['language_version'],'9')
        missing=self.run_check(3); self.assertEqual(missing['result'],'compiler_failed')
        report=self.reader.observation(self.db.execute('select id from observations where snapshot_id=?',(missing['snapshot_id'],)).fetchone()['id'])
        self.assertIn('CS0246',[item['ruleId'] for item in report['data']['diagnostics']])
        self.assertEqual(self.db.execute("select count(*) from observations where kind='compile_check'").fetchone()[0],4)

    def test_missing_compiler_is_not_a_compile_result(self):
        with self.assertRaises(ValueError):
            compile_check(self.reader,self.writer,1,'missing-dotnet-executable-arc')

    def test_assumptions_are_attached_and_affect_identity(self):
        with self.db:
            a=compile_check(self.reader,self.writer,1,DOTNET,assumptions=['Field type is a candidate'])
            b=compile_check(self.reader,self.writer,1,DOTNET,assumptions=['Different hypothesis'])
        self.assertNotEqual(a['snapshot_id'],b['snapshot_id'])
        ident=self.db.execute('select id from observations where snapshot_id=?',(a['snapshot_id'],)).fetchone()['id']
        self.assertEqual(self.reader.observation(ident)['data']['assumptions'],['Field type is a candidate'])

if __name__=='__main__': unittest.main()
