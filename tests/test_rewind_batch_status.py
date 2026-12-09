import tempfile
import unittest
from pathlib import Path
from arc.core import Observation, Snapshot
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.query.rewind_batch import batch_status
from arc.store import connect

class BatchStatusTests(unittest.TestCase):
    def test_latest_attempt_and_pagination(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=connect(Path(tmp)/'db'); w=SQLiteEvidenceWriter(db)
            with db:
                for name,status,attempt in [('A','failed',1),('B','completed_no_source',2),('A','completed',3)]:
                    sid=w.snapshot(Snapshot('rewind-assembly-run',None,options={'metadata_snapshot_id':'m','attempt':attempt}))
                    w.observation(Observation(sid,None,'rewind_assembly_run',{'assembly':name,'status':status,'exit_code':0},name))
                result=batch_status(db,'m',0,1)
                self.assertEqual(result['counts'],{'completed':1,'completed_no_source':1})
                self.assertEqual((result['items'][0]['assembly'],result['next_offset']),('A',1))
                self.assertEqual(batch_status(db,'other')['assemblies_recorded'],0)
            db.close()

    def test_status_can_select_one_output_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=connect(Path(tmp)/'db'); w=SQLiteEvidenceWriter(db)
            with db:
                for attempt,folder,status in [(1,'main','completed'),(2,'other','failed')]:
                    sid=w.snapshot(Snapshot('rewind-assembly-run',None,options={'metadata_snapshot_id':'m','attempt':attempt}))
                    w.observation(Observation(sid,None,'rewind_assembly_run',{'assembly':'A','status':status,'exit_code':0,'output':str(Path(tmp)/folder/'shard'/'attempt')},'A'))
                result=batch_status(db,'m',output=Path(tmp)/'main')
                self.assertEqual(result['counts'],{'completed':1})
                self.assertEqual(batch_status(db,'m')['counts'],{'failed':1})
            db.close()
