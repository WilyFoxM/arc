# ARC Core: source-attributed instruction claims

An instruction-byte claim is a derived, immutable record linked to one specific observation and native entity. It contains the binary SHA-256, ELF VA, byte value, rule version, original address and address space, offset used, and JSON pointers to the source instruction address and bytes. The original observation and its snapshot remain unchanged. Two sources with the same value still create separate claims; repeated indexing of the same observation and rule reuses the same claim ID.

## Indexing selected evidence

```powershell
python -m arc claims-index workspace.sqlite native:0x1000 17 18 --instruction-limit 1000
```

IDs above are examples and are local to each workspace. Supply 1–10 explicit Ghidra instruction and/or Capstone disassembly observation IDs belonging to the selected native entity. The operation checks recorded binary identity and mapping through the same rules as `compare_native_evidence`. It processes at most 1000 instructions **per observation**. Use `--instruction-offset` and the per-source `next_instruction_offset` in the output to process further pages. Offsets refer to each observation sorted by normalized address; sources may have different lengths and must be paged accordingly. A selected prefix is not complete coverage.

The CLI initializes the `claims` table when opening a writable workspace; existing databases get the table on the next writable CLI command, including `python -m arc init workspace.sqlite`. The MCP server is read-only and does not create tables or index claims. Back up important workspaces before any write. SQLite transactions belong to the CLI caller; invalid selections are checked before claim insertion.

## Inspecting alternatives

MCP `instruction_claims` accepts `entity_id`, hexadecimal `address` in ELF VA, `binary_sha256` and optional `limit` (1–100). It returns source-attributed claims grouped by byte value with these statuses:

- `no_claims`: none found in the selected claim index, not proof that no evidence exists.
- `one_observed_value`: one distinct value among returned claims, not a correctness verdict or independent corroboration.
- `different_observed_values`: different byte values among returned claims, not a conclusion about which source is correct.

`truncated` and `complete_for_query` describe the returned records for the exact query only. Even a complete query may omit observations that were never indexed or were beyond a selected indexing page. Different binary hashes are always queried separately. The `source`, `snapshot_id`, limitations and other snapshot provenance come from the original stored observation.

## Current limits

This instruction-claim operation indexes only the `instruction.bytes` property. It compares instructions at the same normalized start address, with original bytes as reported by a verified Ghidra import or a Capstone binary read. It does not infer a function boundary, resolve identity, process ELF relocations, detect semantic conflicts, determine tool independence, choose a winner or model retractions. Other ARC operations record call-site claims and candidate managed/native relations separately; they do not establish verified identities. The snapshot/observation IDs and claim IDs are workspace-local; no cross-workspace identity is claimed.

Source-attributed structured call-site claims are documented separately in [Core call claims](core-call-claims.md).
