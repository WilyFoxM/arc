import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from arc.bridge.csharp_syntax import index_syntax
from arc.bridge.r2unity import import_classes
from arc.bridge.source_tree import import_tree
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.merge.declaration_candidates import index_declarations
from arc.store import connect


@unittest.skipUnless(os.environ.get('ARC_TEST_DOTNET'), 'ARC_TEST_DOTNET is not configured')
class DeclarationTests(unittest.TestCase):
    def test_syntax_and_ambiguous_overloads(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); out = root / 'helper'; obj = root / 'obj'
            project = Path(__file__).resolve().parents[1] / 'tools/csharp-syntax/CSharpSyntax.csproj'
            dotnet = os.environ['ARC_TEST_DOTNET']
            subprocess.run([dotnet, 'build', str(project), '-o', str(out), '--nologo',
                            '-p:BaseIntermediateOutputPath=' + str(obj) + '/', '--ignore-failed-sources'],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
            sources = root / 'src'; sources.mkdir()
            (sources / 'Different.cs').write_text('namespace A { class C<T> { void Run(int x) {} void Run(string x) {} int Value { get; set; } } }')
            (sources / 'Broken.cs').write_text('class Broken { void F( }')
            metadata = root / 'metadata'; metadata.write_bytes(b'metadata')
            binary = root / 'binary'; binary.write_bytes(b'binary')
            export = root / 'classes.json'
            export.write_text(json.dumps({'ok': True, 'types': 1, 'classes': [
                {'index': 0, 'name': 'A.C`1', 'fields': [], 'methods': [
                    {'index': 3, 'name': 'Run', 'parameter_count': 1}, {'index': 4, 'name': 'get_Value', 'parameter_count': 0}]}]}))
            db = connect(root / 'arc.sqlite')
            try:
                import_tree(db, sources)
                mid = import_classes(SQLiteEvidenceWriter(db), export, metadata, binary, 'test')['snapshot_id']
                syntax = index_syntax(db, sources, dotnet, out / 'CSharpSyntax.dll')
                self.assertEqual(syntax['counts']['parsed_with_errors'], 1)
                report = index_declarations(db, mid, syntax['snapshot_id'])
                self.assertEqual((report['types_with_candidates'], report['metadata_methods_with_candidates']), (1, 2))
                relation = db.execute("select data from relations where kind='candidate_source_declaration'").fetchone()
                self.assertEqual(len(json.loads(relation[0])['method_candidates'][0]['source_candidates']), 2)
                self.assertEqual(index_declarations(db, mid, syntax['snapshot_id'])['status'], 'already_indexed')
            finally:
                db.close()
