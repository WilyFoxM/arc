# ARC Rewind Bridge and call-site inventory

`rewind` imports a Rewind-emitted C# file as an immutable snapshot. The user selects an existing entity and a method name, the Rewind version or commit, and the binary used in the analysis:

```text
python -m arc rewind workspace.sqlite output.cs native:0x1000 --method Awake --version <rewind-version-or-commit> --binary libil2cpp.so
```

The full source is retained in the observation, and the snapshot records the source hash, declared binary hash and `user_declared_unverified` attribution. The binary hash is checked against existing native evidence in the workspace; this does not prove that the file was actually produced from that binary, that the selected method belongs to the entity, or that a native address identifies a managed method. Import is idempotent and uses the caller's transaction. This individual `rewind` import command does not run Rewind; the separate `rewind-batch` command does. See [IL2CPP workflow](il2cpp-workflow.md).

A small lexical extractor identifies a uniquely named block-bodied method and direct syntactic calls. Overloads with the same name are rejected, as are interpolated and raw strings and unbalanced delimiters. This is not a C# parser: generic invocations, constructors, delegates, operators, extension binding, preprocessor conditions, and other language constructs may be missed or misidentified. Text, arguments, zero-based half-open character spans and one-based lines are preserved. Syntactic result uses include discarded expression, assignment, nested argument expression, or unknown. They do not prove dataflow, branch conditions, evaluation order, side effects, reachable execution or completeness. In particular, argument_expression means containment in the argument text, not proven value flow. `get_observation_page` with `part=full` can retrieve the full JSON observation; concatenate pages and decode JSON.

`call_site_inventory` is a read-only MCP tool that inventories a single selected observation. For Rewind use `observation_id`, optional exact `callee`, and `offset`/`limit`. For Capstone use optional `target` ELF VA, for example `0x2000`. The Capstone view includes only direct `bl` instructions with a decoded immediate, in an explicitly selected and ELF-mapped range of at most 1000 instructions. The inventory includes original source spans or native instruction index/bytes and an observation ID for full provenance. Both views paginate, and their JSON is bounded to 65536 bytes. Omitted calls, indirect calls and missing mappings must not be interpreted as evidence that no call exists.

A comparison is a human or higher-level analysis step: explicitly select the two observations, check their binary hashes and attribution, and establish the source-name-to-native-target mapping independently. Lexical call-site counts are not dynamic path counts, and two sites can execute on different paths. The view does not automatically equate symbols, prove conflicting behavior, trace register values, model native control flow, or validate a correction.

For a bounded native call-result dependency hypothesis see [native dataflow](native-dataflow.md).

## Comparing a candidate with another C# version

`python -m arc csharp workspace.sqlite candidate.cs native:0x1000 --method Awake --binary libil2cpp.so --role corrected --label "local correction"` imports any user-supplied C# file as `csharp-source`, distinct from a Rewind output. Roles `candidate`, `corrected`, `reference` and `unknown`, the label, and the entity/method/binary association are user declarations, not acceptance or verification. Source hash and full text are preserved; the same lexical extractor and its limitations apply. Roslyn `compile-check` accepts this observation type as well.

`compare_source_native_call_sites` accepts 1–5 `source_observation_ids`, a `native_observation_id`, exact source `callee`, and `native_target` ELF VA. It returns compact lexical-site counts per C# observation and a direct-BL site count for the native observation, plus one evidence-linked example for each. All observations must belong to the same entity and the declared source binary hashes must match the native binary hash. Get all sites through `call_site_inventory` and full provenance through `get_observations`. The caller supplies the source-name-to-native-target mapping: matching hashes do not verify it or the source attribution.

These counts are static and scoped to the selected source bodies and native range. They are not dynamic call counts, proof of equivalence or proof that a corrected file is correct. Missing lexical sites can arise from unsupported C# syntax; indirect native calls, other paths and out-of-range code are not counted.

## Selecting a method in a large source file

Both `rewind` and `csharp` accept `--start-line N --end-line M`: one-based inclusive lines identifying a user-selected excerpt that contains a complete, uniquely named block-bodied method. For example, `--method ExampleMethodB --start-line 657 --end-line 664`. Unsupported C# syntax outside the excerpt is not parsed. Unsupported syntax or unbalanced delimiters inside the excerpt still cause rejection. Selection does not verify type, overload identity, binary attribution or whether the excerpt is the intended method.

The full file remains in the observation, including for compile-check. Call and argument spans are zero-based, half-open character offsets in the full stored text, and lines are one-based in that text. Selection range and offsets are recorded in snapshot options. The source text is decoded as UTF-8 with an optional BOM and CRLF/CR normalized to LF; the raw file bytes and normalized source text have separate SHA-256 identities. The raw SHA-256 stored in the snapshot is calculated from the exact byte buffer used to obtain the source text and calls. The path is provenance, not a guarantee that the current file at that path still contains those bytes.
