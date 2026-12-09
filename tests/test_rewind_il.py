import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from arc.bridge.il2cpp_scan import scan
from arc.bridge.native_candidates import import_native_candidates
from arc.bridge.r2unity import import_classes
from arc.bridge.rewind_il import import_rewind_il
from arc.bridge.elf_slices import import_elf_slices
from arc.core import Observation, Snapshot
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.analysis import method_packet
from arc.evidence import validate_references
from arc.merge.metadata_methods import index_methods
from arc.query.native_method import native_method_context
from arc.store import connect, digest
from test_il2cpp_scan import elf, metadata, classes

class RewindIlTests(unittest.TestCase):
    def test_il_attribution_ambiguity_and_full_metadata_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); binary=root/'game.so'; binary.write_bytes(elf())
            meta=root/'metadata';meta.write_bytes(metadata()); c=classes();c['classes'][0]['methods'][0]['parameter_count']=0
            exported=root/'classes.json';exported.write_text(json.dumps(c))
            mapping=root/'map.json';mapping.write_text(json.dumps(scan(elf(),metadata(),c)[1]))
            dotnet=root/'dotnet';dotnet.write_bytes(b'dotnet'); helper=root/'RewindIl.dll';helper.write_bytes(b'helper');(root/'Mono.Cecil.dll').write_bytes(b'cecil')
            output=root/'output';(output/'assemblies').mkdir(parents=True);(output/'assemblies'/'Example.dll').write_bytes(b'assembly')
            (output/'recovery-report.tsv').write_text('gaps\tExample.A::Run\tunknown operation\n')
            db=connect(root/'workspace.sqlite');w=SQLiteEvidenceWriter(db)
            try:
                with db:
                    ms=import_classes(w,exported,meta,binary,'test')['snapshot_id']
                    ns=import_native_candidates(db,mapping,ms,meta,binary)['snapshot_id']
                    rs=w.snapshot(Snapshot('rewind-assembly-run',None,options={'metadata_snapshot_id':ms,'metadata_sha256':digest(meta),
                        'binary_sha256':digest(binary),'assembly':'Example'}))
                    w.observation(Observation(rs,None,'rewind_assembly_run',{'status':'completed','output':str(output)}))
                    self.assertEqual(index_methods(db,ms)['methods'],1)
                def fake_run(args,stdout,**kwargs):
                    for i,t in enumerate(('Example.A','Outer.A')):
                        value={'assembly':'Example','declaring_type':t,'name':'Run','parameter_count':0,'rebuilt_token':str(i),
                            'has_body':True,'instructions':[{'offset':0,'opcode':'ldc.r4','operand':{'kind':'float32','bits':'0x7fc00001','text':'NaN'}}]}
                        stdout.write((json.dumps(value)+'\n').encode())
                    return SimpleNamespace(returncode=0,stderr=b'')
                with patch('arc.bridge.rewind_il.subprocess.run',side_effect=fake_run):
                    with db: result=import_rewind_il(db,rs,meta,exported,dotnet,helper)
                    self.assertEqual(result['counts']['candidate_relations'],2)
                    self.assertEqual(result['counts']['short_type_candidates'],1)
                    with db: self.assertEqual(import_rewind_il(db,rs,meta,exported,dotnet,helper)['status'],'already_indexed')
                import_elf_slices(db,ns,binary,max_bytes=16)
                result=native_method_context(db,ns,0)
                self.assertEqual(len(result['lifted']['items']),2)
                self.assertEqual({x['association']['match_rule'] for x in result['lifted']['items']},
                    {'assembly_qualified_type_name_method_name_parameter_count','assembly_short_type_name_method_name_parameter_count_declaring_type_unresolved'})
                data=json.loads(db.execute("select data from observations where kind='rewind_il_method' limit 1").fetchone()[0])
                self.assertEqual(data['instructions'][0]['operand']['bits'],'0x7fc00001')
                native=result['native']['items'][0]; lift=result['lifted']['items'][0]
                packet=method_packet(db,result['metadata_method_id'],[result['metadata_observation_id'],native['body_observations'][0]['observation_id'],lift['observation_id']],
                    [native['relation_id'],lift['relation_id']])
                self.assertEqual([x['scope'] for x in packet['observations']],['selected_entity','candidate_native_address','candidate_lifted_method'])
                refs=[{'kind':'observation','id':x} for x in packet['manifest']['observation_ids']]
                self.assertTrue(validate_references(db,result['metadata_method_id'],refs,packet['manifest'])['all_valid'])
            finally: db.close()
