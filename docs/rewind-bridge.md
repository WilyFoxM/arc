# ARC Rewind Bridge and call-site inventory

`rewind` imports a Rewind-emitted C# file as an immutable snapshot. The user selects an existing entity and a method name, the Rewind version or commit, and the binary used in the analysis:

```text
python -m arc rewind workspace.sqlite output.cs native:0x1000 --method Awake --version <rewind-version-or-commit> --binary libil2cpp.so
```

The full source is retained in the observation, and the snapshot records the source hash, declared binary hash and `user_declared_unverified` attribution. The binary hash is checked against existing native evidence in the workspace; this does not prove that the file was actually produced from that binary, that the selected method belongs to the entity, or that a native address identifies a managed method. Import is idempotent and uses the caller's transaction. No Rewind executable is run.

A small lexical extractor identifies a uniquely named block-bodied method and direct syntactic calls. Overloads with the same name are rejected, as are interpolated and raw strings and unbalanced delimiters. This is not a C# parser: generic invocations, constructors, delegates, operators, extension binding, preprocessor conditions, and other language constructs may be missed or misidentified. Text, arguments, zero-based half-open character spans and one-based lines are preserved. Syntactic result uses include discarded expression, assignment, nested argument expression, or unknown. They do not prove dataflow, branch conditions, evaluation order, side effects, reachable execution or completeness. In particular, argument_expression means containment in the argument text, not proven value flow. `get_observation_page` with `part=full` can retrieve the full JSON observation; concatenate pages and decode JSON.

`call_site_inventory` is a read-only MCP tool that inventories a single selected observation. For Rewind use `observation_id`, optional exact `callee`, and `offset`/`limit`. For Capstone use optional `target` ELF VA, for example `0x2000`. The Capstone view includes only direct `bl` instructions with a decoded immediate, in an explicitly selected and ELF-mapped range of at most 1000 instructions. The inventory includes original source spans or native instruction index/bytes and an observation ID for full provenance. Both views paginate, and their JSON is bounded to 65536 bytes. Omitted calls, indirect calls and missing mappings must not be interpreted as evidence that no call exists.

A comparison is a human or higher-level analysis step: explicitly select the two observations, check their binary hashes and attribution, and establish the source-name-to-native-target mapping independently. Lexical call-site counts are not dynamic path counts, and two sites can execute on different paths. The view does not automatically equate symbols, prove conflicting behavior, trace register values, model native control flow, or validate a correction.

