using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Mono.Cecil;

if (args.Length != 4) { Console.Error.WriteLine("usage: RewindRepair assembly.dll sourceRoot emptyOutputRoot diagnostics.json"); return 2; }
string sourceRoot=Path.GetFullPath(args[1]), outputRoot=Path.GetFullPath(args[2]);
if (!Directory.Exists(sourceRoot) || Directory.Exists(outputRoot) && Directory.EnumerateFileSystemEntries(outputRoot).Any())
    throw new ArgumentException("source must exist and output must be empty");
if (outputRoot.StartsWith(sourceRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) || sourceRoot.StartsWith(outputRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) || string.Equals(sourceRoot,outputRoot,StringComparison.OrdinalIgnoreCase))
    throw new ArgumentException("source and output directories must be disjoint");
using var doc=JsonDocument.Parse(File.ReadAllText(args[3]));
var diagnostics=doc.RootElement.EnumerateArray().Select(x => new { Path=x.GetProperty("path").GetString()!, Line=x.GetProperty("line").GetInt32(), Column=x.GetProperty("column").GetInt32(), Name=x.GetProperty("name").GetString()!, Allowed=x.GetProperty("allowed").EnumerateArray().Select(y=>y.GetString()!).ToArray() }).ToList();
using var module=ModuleDefinition.ReadModule(args[0],new ReaderParameters { ReadSymbols=false, ReadingMode=ReadingMode.Deferred });
IEnumerable<TypeDefinition> AllTypes(IEnumerable<TypeDefinition> types) { foreach (var t in types) { yield return t; foreach (var n in AllTypes(t.NestedTypes)) yield return n; } }
var types=AllTypes(module.Types).GroupBy(t=>t.FullName.Replace('/','.')).ToDictionary(g=>g.Key,g=>g.ToList());
var changes=new List<object>(); var rejected=new List<object>();
foreach (string path in Directory.EnumerateFiles(sourceRoot,"*.cs",SearchOption.AllDirectories))
{
    string rel=Path.GetRelativePath(sourceRoot,path).Replace('\\','/'); string text=File.ReadAllText(path);
    var tree=CSharpSyntaxTree.ParseText(text); var root=tree.GetRoot(); var replacements=new Dictionary<TypeSyntax,TypeSyntax>();
    foreach(var d in diagnostics.Where(x=>x.Path==rel))
    {
        var lines=tree.GetText().Lines;
        if (d.Line<1 || d.Line>lines.Count) { rejected.Add(new {path=rel,d.Line,d.Column,reason="invalid_location"}); continue; }
        var line=lines[d.Line-1];
        if (d.Column<1 || d.Column>line.Span.Length+1) { rejected.Add(new {path=rel,d.Line,d.Column,reason="invalid_location"}); continue; }
        var node=root.FindToken(line.Start+d.Column-1).Parent?.AncestorsAndSelf().OfType<IdentifierNameSyntax>().FirstOrDefault();
        if (node==null || node.Identifier.ValueText!=d.Name || node.Parent is not VariableDeclarationSyntax decl || decl.Type!=node || decl.Parent is not FieldDeclarationSyntax field)
            { rejected.Add(new {path=rel,d.Line,d.Column,reason="not_simple_field_type"}); continue; }
        var nameParts=field.Ancestors().OfType<BaseNamespaceDeclarationSyntax>().Reverse().Select(n=>n.Name.ToString())
            .Concat(field.Ancestors().OfType<TypeDeclarationSyntax>().Reverse().Select(t=>t.Identifier.ValueText+(t.TypeParameterList is {Parameters.Count:>0} p ? "`"+p.Parameters.Count : "")));
        string name=string.Join('.',nameParts);
        if (!types.TryGetValue(name,out var candidates) || candidates.Count!=1)
            { rejected.Add(new {path=rel,d.Line,d.Column,reason="ambiguous_declaring_type"}); continue; }
        var fieldTypes=field.Declaration.Variables.Select(v=>candidates[0].Fields.Where(f=>f.Name==v.Identifier.ValueText).Select(f=>f.FieldType.FullName.Replace('/','.')).ToArray()).ToArray();
        if (fieldTypes.Any(x=>x.Length!=1) || fieldTypes.Select(x=>x[0]).Distinct().Count()!=1)
            { rejected.Add(new {path=rel,d.Line,d.Column,reason="field_mapping_not_unique"}); continue; }
        string full=fieldTypes[0][0];
        if (!full.EndsWith('.'+d.Name,StringComparison.Ordinal) || !d.Allowed.Contains(full,StringComparer.Ordinal) || !Regex.IsMatch(full,@"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$"))
            { rejected.Add(new {path=rel,d.Line,d.Column,reason="unsupported_or_mismatched_metadata_type"}); continue; }
        replacements[node]=SyntaxFactory.ParseTypeName("global::"+full).WithTriviaFrom(node);
        changes.Add(new {path=rel,d.Line,d.Column,original=d.Name,qualified=full,declaring_type=name,fields=field.Declaration.Variables.Select(v=>v.Identifier.ValueText).ToArray()});
    }
    if (replacements.Count>0) root=root.ReplaceNodes(replacements.Keys,(old,_)=>replacements[old]);
    string target=Path.Combine(outputRoot,Path.GetRelativePath(sourceRoot,path)); Directory.CreateDirectory(Path.GetDirectoryName(target)!);
    File.WriteAllText(target,root.ToFullString(),new System.Text.UTF8Encoding(false));
}
Console.WriteLine(JsonSerializer.Serialize(new {changes,rejected,notice="Candidate qualifications use Rewind-emitted type metadata; they are not proof of original identity or behavior."}));
return 0;
