using System.Text.Json;
using Mono.Cecil;
using Mono.Cecil.Cil;

if (args.Length != 1) { Console.Error.WriteLine("usage: RewindIl assembly.dll"); return 2; }
using var module = ModuleDefinition.ReadModule(args[0], new ReaderParameters { ReadSymbols = false, InMemory = false, ReadingMode = ReadingMode.Deferred });
IEnumerable<TypeDefinition> AllTypes(IEnumerable<TypeDefinition> types)
{
    foreach (var t in types) { yield return t; foreach (var child in AllTypes(t.NestedTypes)) yield return child; }
}
object? Operand(object? operand) => operand switch {
    null => null,
    Instruction x => new { kind = "branch", offset = x.Offset },
    Instruction[] xs => new { kind = "switch", offsets = xs.Select(x => x.Offset).ToArray() },
    VariableDefinition x => new { kind = "local", index = x.Index, type = x.VariableType.FullName },
    ParameterDefinition x => new { kind = "parameter", index = x.Index, name = x.Name, type = x.ParameterType.FullName },
    MemberReference x => new { kind = "member", name = x.FullName, token = x.MetadataToken.ToString() },
    float x => new { kind = "float32", bits = $"0x{BitConverter.SingleToUInt32Bits(x):x8}", text = x.ToString("R", System.Globalization.CultureInfo.InvariantCulture) },
    double x => new { kind = "float64", bits = $"0x{BitConverter.DoubleToUInt64Bits(x):x16}", text = x.ToString("R", System.Globalization.CultureInfo.InvariantCulture) },
    sbyte or byte or short or ushort or int or uint or long or ulong or string => operand,
    _ => new { kind = "other", text = operand.ToString() }
};
foreach (var type in AllTypes(module.Types))
foreach (var method in type.Methods)
{
    try {
        var body = method.HasBody ? method.Body : null;
        var value = new { assembly = module.Assembly.Name.Name, declaring_type = type.FullName.Replace('/', '.'), name = method.Name,
            parameter_count = method.Parameters.Count, parameters = method.Parameters.Select(p => p.ParameterType.FullName).ToArray(),
            return_type = method.ReturnType.FullName, generic_arity = method.GenericParameters.Count,
            rebuilt_token = method.MetadataToken.ToString(), has_body = body != null,
            init_locals = body?.InitLocals, max_stack = body?.MaxStackSize,
            locals = body?.Variables.Select(v => new { index = v.Index, type = v.VariableType.FullName }).ToArray(),
            instructions = body?.Instructions.Select(i => new { offset = i.Offset, opcode = i.OpCode.Name, operand = Operand(i.Operand) }).ToArray(),
            exception_handlers = body?.ExceptionHandlers.Select(e => new { kind = e.HandlerType.ToString(), try_start = e.TryStart?.Offset, try_end = e.TryEnd?.Offset,
                handler_start = e.HandlerStart?.Offset, handler_end = e.HandlerEnd?.Offset, filter_start = e.FilterStart?.Offset, catch_type = e.CatchType?.FullName }).ToArray() };
        Console.WriteLine(JsonSerializer.Serialize(value));
    } catch (Exception ex) { Console.WriteLine(JsonSerializer.Serialize(new { assembly = module.Assembly.Name.Name, declaring_type = type.FullName.Replace('/', '.'), name = method.Name, rebuilt_token = method.MetadataToken.ToString(), error = ex.GetType().Name + ": " + ex.Message })); }
}
return 0;
