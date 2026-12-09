# Roslyn compile check

ARC offers two separate checks: `compile-check` for one imported source observation, described below, and `roslyn-tree-check` for each assembly source group in an imported tree. `rewind-batch` uses the assembly check and can run an additional check with `--extra-reference-dir`. Each check preserves its own source observations, reference hashes, diagnostics and result; reused checks retain their original result and snapshot ID. See [IL2CPP workflow](il2cpp-workflow.md) for batch usage.

`compile-check` compiles the C# text already stored in a Rewind, imported C# or ILSpy observation as a library, and attaches a separate `compile_check` observation to the same entity. It uses `csc.dll` from an installed .NET SDK, directly through `dotnet`; no project, NuGet restore, custom build steps, analyzers, source generators, or generated assembly are executed. Output is written only in a temporary directory and discarded.

```text
python -m arc compile-check workspace.sqlite 123 --dotnet D:/tools/dotnet/dotnet.exe --langversion 9 --reference D:/refs/UnityEngine.CoreModule.dll --reference D:/refs/Assembly-CSharp.dll
```

Find the input observation with `function_context`. The command prints the check snapshot ID, status and diagnostic count; find its new observation in `function_context` and read it using `get_observation_page` (`part=full`, concatenate text pages, then decode JSON). Its source observation ID, source hash, compiler and SDK versions, reference paths and SHA-256 hashes, additional source hashes, language version, result and diagnostics are recorded. The result `compiled` means the compiler produced a library for this exact input set; `compiler_failed` means Roslyn emitted at least one error. `timed_out` and `tool_failed` are separate from compiler errors. Diagnostics use SARIF 2.1 result objects; locations in the main source are rewritten to `arc-observation:<id>`. Warnings can be present in a successful compilation.

The default .NET reference assemblies come from the newest installed Microsoft.NETCore.App.Ref pack matching the selected SDK major version. `--sdk-version` selects an SDK installed beside the specified dotnet executable. `--framework-ref-dir` selects a different framework reference directory; `--reference` can be repeated for assemblies, `--reference-dir` includes all DLLs in a directory, and `--source` can be repeated for additional C# files. Use reference assemblies and companion sources corresponding to the actual project and target; adding broad directories may introduce duplicates or incompatible APIs. The language version defaults to `latest`; select the intended version explicitly for reproducibility. `--timeout` defaults to 60 seconds.

Sources and references are checked by hash; a change during compilation discards the result. The source observation's identity and relationship to a binary remain as originally attributed. A missing reference can make valid source fail, while permissive or inappropriate references can make it pass. Direct csc checks do not reproduce Unity's project settings, scripting defines, generated code, build pipeline or platform runtime. Compilation is not behavioral equivalence, proof of correct decompilation, execution, or a Unity build.

Compiler options follow Microsoft's documentation for [SARIF error logs](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/compiler-options/errors-warnings) and [explicit references](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/compiler-options/inputs).

Repeat `--assumption TEXT` to preserve explicit assumptions alongside a compile-check observation. Assumptions are user-provided context, not facts verified by Roslyn; they contribute to the snapshot identity.
