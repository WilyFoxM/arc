import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from arc.bridge.csharp_syntax import index_syntax
from arc.core import Entity, Observation, Snapshot
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.store import connect


class SyntaxLockTests(unittest.TestCase):
    def test_external_parser_does_not_hold_writer_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/'src'; root.mkdir(); helper=Path(tmp)/'helper.dll'; helper.touch()
            (Path(tmp)/'Microsoft.CodeAnalysis.CSharp.dll').touch(); (Path(tmp)/'Microsoft.CodeAnalysis.dll').touch()
            exe=Path(tmp)/'dotnet'; exe.touch(); dbpath=Path(tmp)/'db'; db=connect(dbpath); w=SQLiteEvidenceWriter(db)
            with db:
                db.execute('create table concurrent_check(value integer)')
                w.entity(Entity('source','source','source_file',{'root':str(root.resolve())}))
                sid=w.snapshot(Snapshot('source',None))
                w.observation(Observation(sid,'source','csharp_file',{'text':'class C {}'}))
            def parse(*args,**kwargs):
                other=sqlite3.connect(dbpath,timeout=0.1)
                other.execute('insert into concurrent_check values (1)'); other.commit(); other.close()
                item=json.loads(kwargs['input'].splitlines()[0])
                return SimpleNamespace(returncode=0,stderr='',stdout=json.dumps({'id':item['id'],'status':'parsed','types':[]})+'\n')
            with patch('arc.bridge.csharp_syntax.subprocess.run',side_effect=parse):
                self.assertEqual(index_syntax(db,root,exe,helper)['status'],'indexed')
            self.assertEqual(db.execute('select count(*) from concurrent_check').fetchone()[0],1)
            db.close()
