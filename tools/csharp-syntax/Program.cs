using System.Text.Json;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

// Line-oriented input and output allow the caller to attribute each result to
// an immutable ARC observation. No compilation, loading or execution of input.
while (Console.ReadLine() is { } line)
{
    long id = 0;
    try
    {
        using var input = JsonDocument.Parse(line);
        id = input.RootElement.GetProperty("id").GetInt64();
        var source = input.RootElement.GetProperty("text").GetString() ?? "";
        var tree = CSharpSyntaxTree.ParseText(source, new CSharpParseOptions(LanguageVersion.Latest));
        var root = tree.GetRoot();
        var errors = tree.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error)
            .Select(d => new { code = d.Id, line = d.Location.GetLineSpan().StartLinePosition.Line + 1 }).ToArray();
        var types = new List<object>();
        foreach (var node in root.DescendantNodes().Where(n => n is BaseTypeDeclarationSyntax or DelegateDeclarationSyntax))
        {
            string name;
            int arity;
            SyntaxList<MemberDeclarationSyntax> members;
            if (node is TypeDeclarationSyntax type) { name = type.Identifier.ValueText; arity = type.TypeParameterList?.Parameters.Count ?? 0; members = type.Members; }
            else if (node is EnumDeclarationSyntax e) { name = e.Identifier.ValueText; arity = 0; members = default; }
            else if (node is DelegateDeclarationSyntax d) { name = d.Identifier.ValueText; arity = d.TypeParameterList?.Parameters.Count ?? 0; members = default; }
            else continue;
            var namespaceParts = node.Ancestors().OfType<BaseNamespaceDeclarationSyntax>().Reverse().Select(x => x.Name.ToString());
            var parents = node.Ancestors().OfType<TypeDeclarationSyntax>().Reverse()
                .Select(x => x.Identifier.ValueText + (x.TypeParameterList is { Parameters.Count: > 0 } tp ? "`" + tp.Parameters.Count : ""));
            var own = name + (arity > 0 ? "`" + arity : "");
            var fullName = string.Join(".", namespaceParts.Concat(parents).Append(own));
            var methods = new List<object>();
            foreach (var member in members)
            {
                if (member is MethodDeclarationSyntax m)
                    methods.Add(new { name = m.Identifier.ValueText, generic_arity = m.TypeParameterList?.Parameters.Count ?? 0,
                        parameter_count = m.ParameterList.Parameters.Count, parameters = m.ParameterList.Parameters.Select(p => p.Type?.ToString() ?? "").ToArray(),
                        return_type = m.ReturnType.ToString(), line = m.GetLocation().GetLineSpan().StartLinePosition.Line + 1 });
                else if (member is ConstructorDeclarationSyntax c)
                    methods.Add(new { name = c.Modifiers.Any(SyntaxKind.StaticKeyword) ? ".cctor" : ".ctor", generic_arity = 0,
                        parameter_count = c.ParameterList.Parameters.Count, parameters = c.ParameterList.Parameters.Select(p => p.Type?.ToString() ?? "").ToArray(),
                        return_type = "", line = c.GetLocation().GetLineSpan().StartLinePosition.Line + 1 });
                else if (member is PropertyDeclarationSyntax p)
                {
                    if (p.ExpressionBody != null)
                        methods.Add(new { name = "get_" + p.Identifier.ValueText, generic_arity = 0, parameter_count = 0,
                            parameters = Array.Empty<string>(), return_type = p.Type.ToString(), line = p.GetLocation().GetLineSpan().StartLinePosition.Line + 1 });
                    foreach (var accessor in p.AccessorList?.Accessors ?? default)
                    {
                        bool get = accessor.IsKind(SyntaxKind.GetAccessorDeclaration);
                        if (!get && !accessor.IsKind(SyntaxKind.SetAccessorDeclaration) && !accessor.IsKind(SyntaxKind.InitAccessorDeclaration)) continue;
                        methods.Add(new { name = (get ? "get_" : "set_") + p.Identifier.ValueText, generic_arity = 0,
                            parameter_count = get ? 0 : 1, parameters = get ? Array.Empty<string>() : new[] { p.Type.ToString() },
                            return_type = get ? p.Type.ToString() : "void", line = accessor.GetLocation().GetLineSpan().StartLinePosition.Line + 1 });
                    }
                }
            }
            types.Add(new { name, generic_arity = arity, full_name = fullName, kind = node.Kind().ToString(),
                line = node.GetLocation().GetLineSpan().StartLinePosition.Line + 1, methods });
        }
        Console.WriteLine(JsonSerializer.Serialize(new { id, status = errors.Length == 0 ? "parsed" : "parsed_with_errors", errors, types }));
    }
    catch (Exception ex)
    {
        Console.WriteLine(JsonSerializer.Serialize(new { id, status = "error", error = ex.Message }));
    }
}
