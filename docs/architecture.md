# ARC architecture and status

ARC (Abstract Representation of Code) combines source-attributed observations and candidate interpretations of code. The implemented Python prototype uses SQLite; component boundaries and a stable public schema are still evolving.

```mermaid
flowchart LR
  B[Analysis backends and inputs] --> Bridge[ARC Bridge]
  Bridge --> Core[ARC Core evidence]
  Core --> Merge[ARC Merge candidates and claims]
  Merge --> Query[ARC Query / Context]
  Query --> Consumer[Agent or application]
  Chimera[Chimera ARC project integration] -.-> Core
```

`arc.core` defines snapshots, entities, observations, relations and claims, with SQLite reader/writer adapters. Ghidra and Capstone expose an initial evidence-writer contract; other importers, batch workflows and MCP queries also use the SQLite schema directly. The contract does not establish semantic identity or define portable IDs, migration or concurrency across storage implementations.

`arc.bridge` includes Ghidra and Capstone adapters, metadata and source importers, candidate native mapping and experimental Rewind orchestration. Rewind runs as a separately supplied tool. Its source and rebuilt managed IL are stored as observations with candidate associations, not accepted as original code. See [Bridge contract](bridge-contract.md) and [IL2CPP workflow](il2cpp-workflow.md).

`arc.merge` and related query modules compare selected native evidence, index source-attributed claims and create bounded candidate associations. They do not automatically resolve every conflict or prove identity. Query/Context provides a read-only MCP interface, paged evidence and method context; limits and truncation remain visible. See [Merge comparison](merge-comparison.md) and [Core claims](core-claims.md).

[Chimera ARC](https://github.com/WilyFoxM/chimera-arc) is a separate integration project. Its inventory is implemented, while `.chimera` persistence and transferable recipes remain planned. The current ARC SQLite workspace stores evidence as well as operational records and is not the proposed `.chimera` format.
