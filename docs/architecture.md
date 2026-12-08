# ARC architecture and migration

ARC (Abstract Representation of Code) is the common model and runtime direction. ARC Core, ARC Merge, ARC Query/Context and ARC Bridge are planned subsystems; their precise APIs and storage are not yet specified.

```mermaid
flowchart LR
  B[Analysis backends and other sources] --> Bridge[ARC Bridge]
  Bridge --> Merge[ARC Merge]
  Merge --> Core[ARC Core representation]
  Core --> Query[ARC Query / Context]
  Query --> Consumer[Agent, application or other consumer]
  Chimera[Chimera ARC: project integration and .chimera service state] -.-> Core
```

Ghidra, Capstone and Rewind are initial Bridge targets. The Ghidra export importer, Capstone disassembler and [Rewind IL2CPP Decompiler](https://github.com/ratman-bit/Rewind-IL2CPP-Decompiler) C# importer live in `arc/bridge`. These are prototype adapters; the Rewind importer preserves emitted source and provides a limited lexical call inventory, not semantic analysis. Merge preserves distinct source observations, conflicting interpretations and their provenance. Query/Context chooses information under explicit limits and exposes uncertainty and truncation. Source data is not automatically true merely because it was imported. See [Merge research](merge-research.md) for cross-reference and address-mapping considerations.

Chimera ARC is a separate wrapper for integrating ARC Core into a project. Its `.chimera` file is intended for indexes, logs, hashes and other service information. Format, versioning, concurrency, recovery, portability and what is reproducible are not decided. Do not equate this file with the current prototype SQLite workspace, which also stores observations and relations.

The initial `arc.core` package defines source snapshots, entities, observations and relations, plus evidence reader/writer interfaces. `SQLiteEvidenceWriter` and `SQLiteEvidenceReader` adapt these records to the existing workspace schema. Both current native bridges write their records through this adapter. Transactions remain caller-owned; the Core types do not by themselves validate identities or semantics. Reader pagination limits the number of records, not the size of an individual observation.

Both bridge entry points and binary identity checks accept an `EvidenceWriter` rather than a SQLite connection. The CLI creates a SQLite writer inside the caller-owned transaction. The MCP server and other importers still query the SQLite schema directly; a full Core/Bridge contract, schema evolution, broader Merge and Chimera separation are future work. The concepts described in historical material, including QDS, remain concepts rather than additional declared components.

The first ARC Merge slice is a read-only comparison of selected native instruction observations, exposed through MCP as `compare_native_evidence`. See [Merge comparison](merge-comparison.md). It reports matches and conflicts without modifying evidence or resolving managed/native identities; broader reconciliation remains future work.
