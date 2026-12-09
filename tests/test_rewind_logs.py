import tempfile
import unittest
from pathlib import Path
from arc.bridge.rewind_logs import index_logs
from arc.core import Observation, Snapshot
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.store import connect


class RewindLogsTests(unittest.TestCase):
    def test_log_attribution_missing_and_repeat(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); output=root/'output'; output.mkdir(); log=output/'rewind.log'; log.write_text('note: closest signature',encoding='utf-8')
            db=connect(root/'db'); w=SQLiteEvidenceWriter(db)
            with db:
                for name,path in [('A',log),('B',output/'missing.log'),('C',root/'elsewhere.log')]:
                    sid=w.snapshot(Snapshot('rewind-assembly-run',None,options={'metadata_snapshot_id':'m','assembly':name}))
                    w.observation(Observation(sid,None,'rewind_assembly_run',{'assembly':name,'log':str(path)},name))
                first=index_logs(db,'m',output)
                self.assertEqual(first['counts']['indexed'],1)
                self.assertEqual([x['assembly'] for x in first['errors']],['B'])
                self.assertEqual(index_logs(db,'m',output)['counts']['already_indexed'],1)
                self.assertEqual(db.execute("select count(*) from observations where kind='rewind_run_log'").fetchone()[0],1)
            db.close()
