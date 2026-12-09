# IL2CPP analysis workflow

This experimental workflow creates source-attributed evidence for an IL2CPP binary. It does not import an entire Unity project or establish complete function bodies, correct decompilation or equivalent behavior. Commands below are PowerShell examples from the ARC repository root; replace every placeholder with your own paths and tool versions.

## Inputs and tools

- An IL2CPP binary and `global-metadata.dat` from the same build. Android APK inputs should be the actual APK and its extracted ARM64 `libil2cpp.so` and metadata.
- A full r2unity classes JSON export, generated separately for those exact inputs. The classes export's association with the supplied files is declared by the operator; ARC also validates metadata indices, tokens and names where described below.
- Rewind IL2CPP Decompiler and its dependencies, separately installed. Rewind signature libraries may not exactly match the game's Unity version; inspect the run logs.
- Python dependencies from `requirements.txt`; the helpers below target .NET 10. A .NET SDK and suitable reference assemblies are required for Roslyn checks.

Build the helpers, setting `CECIL` to a compatible separately supplied `Mono.Cecil.dll` (for example one distributed alongside the Rewind build):

```powershell
$DOTNET = 'C:/path/to/dotnet.exe'
$CECIL = 'C:/path/to/Mono.Cecil.dll'
& $DOTNET build tools/csharp-syntax/CSharpSyntax.csproj -o .local/csharp-syntax
& $DOTNET build tools/rewind-il/RewindIl.csproj -o .local/rewind-il "-p:CecilPath=$CECIL"
```

The `rewind-repair` helper is an experimental, separately invoked candidate transformation; it is not part of the batch pipeline or proof of original behavior. Build it with `dotnet build tools/rewind-repair/RewindRepair.csproj -o .local/rewind-repair "-p:CecilPath=$CECIL"`. It accepts a Rewind-emitted assembly, a source root, a separate empty output root and a JSON array of diagnostic locations. Each entry has `path` (relative to the source root, with `/` separators), one-based `line` and `column`, ambiguous simple `name`, and an `allowed` array containing the two qualified names from Roslyn's CS0104 diagnostic. The helper copies C# files to the output root and only qualifies a simple field type when the matching field types in Rewind's rebuilt assembly identify one of the diagnostic alternatives. Its JSON output lists changes and rejected locations. The caller must preserve the input, provenance and output separately and run any desired compile check; no recovered source is automatically corrected by `rewind-batch`.

## Import metadata and native candidates

```powershell
$PY = '.venv/Scripts/python'
$DB = '.local/workspace.sqlite'
$BINARY = 'C:/path/to/libil2cpp.so'
$METADATA = 'C:/path/to/global-metadata.dat'
$CLASSES = 'C:/path/to/classes.json'
& $PY -m arc init $DB
& $PY -m arc binary-artifact $DB $BINARY --role il2cpp_native_binary
& $PY -m arc binary-artifact $DB $METADATA --role il2cpp_metadata
& $PY -m arc verify-apk-inputs $DB 'C:/path/to/game.apk' --binary $BINARY --metadata $METADATA --abi arm64-v8a
$META = (& $PY -m arc r2unity-classes $DB $CLASSES --binary $BINARY --metadata $METADATA --version 'r2unity-version' | ConvertFrom-Json).snapshot_id
& $PY -m arc metadata-method-index $DB $META
& $PY -m arc.bridge.il2cpp_scan $BINARY $METADATA $CLASSES --output-prefix '.local/scan'
```

The APK verification command is Android-specific; omit it for other inputs. The scanner currently supports metadata wire versions 31 and 39 with AArch64 ELF64 or PE32+ x86-64, subject to the relocation and structural restrictions in [Bridge contract](bridge-contract.md). It writes a candidate map and report; inspect both before import and do not assume unsupported modules were resolved.

```powershell
$NATIVE = (& $PY -m arc native-candidates $DB '.local/scan.map.json' $META --binary $BINARY --metadata $METADATA --provenance 'scanner and version used' | ConvertFrom-Json).snapshot_id
$SLICES = (& $PY -m arc elf-native-slices $DB $NATIVE --binary $BINARY | Select-Object -Last 1 | ConvertFrom-Json).snapshot_id
& $PY -m arc elf-slice-calls $DB $SLICES
```

`elf-native-slices` applies only to AArch64 ELF candidates. It stores raw bytes and decoded instructions up to the next candidate entry or a byte/segment limit; boundaries are unverified and can include data or omit code. Direct `BL` targets are recorded; a relation is created when a target matches an indexed entry. Unknown targets remain observations; indirect calls and tail branches are not resolved. PE x64 has separate selected-method body and field-layout commands; see the [Bridge contract](bridge-contract.md).

## Run Rewind and compile checks

Use the actual game input accepted by Rewind (for Android, preferably the APK so it can identify the Unity version). Output must be a separate directory. `--il-extractor` and `--classes` enable import of Rewind-emitted managed IL, and must be supplied together.

```powershell
& $PY -m arc rewind-batch $DB 'C:/path/to/game.apk' $META `
  --binary $BINARY --metadata $METADATA --dotnet $DOTNET `
  --rewind 'C:/path/to/rewind.dll' `
  --extractor '.local/csharp-syntax/CSharpSyntax.dll' `
  --il-extractor '.local/rewind-il/RewindIl.dll' --classes $CLASSES `
  --output '.local/rewind-batch' --threads 1 --memory-mib 8192
& $PY -m arc rewind-batch-status $DB $META --output '.local/rewind-batch' --limit 100
& $PY -m arc rewind-log-index $DB $META --output '.local/rewind-batch'
```

Each assembly attempt has its own output, log and provenance. The batch imports source, syntax candidates, compilation diagnostics and reconstructed IL where available; failures and limits are recorded. Repeat the same command to resume. The status command counts recorded attempts, not unstarted or currently running assemblies. Inspect `index_error`, `il_index_error`, attempt status, logs and individual compile results. A Rewind exit code of zero does not establish that its output compiles.

`--extra-reference-dir` can be repeated to run an additional Roslyn check using a different reference set. The exact selected DLL hashes are recorded. Reference mismatches can cause or conceal errors, and compiler errors can mask later diagnostics. Check both source-level and assembly-level results. `--reconstruct-state-machines` asks Rewind for reconstructed async/iterator syntax instead of its default emitted state-machine classes. Check tool help and [compile checks](compile-check.md) for settings and limitations.

## Query and preserve results

Start `python -m arc serve WORKSPACE` and use `native_method_context` with the native candidate snapshot and metadata method index. Follow returned source, native-body, call, lifted-IL and compile observation IDs with paged MCP tools. Candidate relations may be ambiguous, including same-name and same-parameter-count matches and the explicitly marked short-type fallback. Rewind-rebuilt managed IL is not original game IL or Rewind's internal SSA.

The database may contain full input binaries and extracted source. Keep it private and out of Git. When copying an active workspace, use SQLite's backup API rather than copying the database file directly. Neither this workflow nor a successful compile proves runtime behavior or completeness of an entire game.
