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

Ghidra, Capstone and Rewind are initial Bridge targets. [Rewind IL2CPP Decompiler](https://github.com/ratman-bit/Rewind-IL2CPP-Decompiler) is the intended Rewind target; its integration protocol and implementation remain to be designed. Merge preserves distinct source observations, conflicting interpretations and their provenance. Query/Context chooses information under explicit limits and exposes uncertainty and truncation. Source data is not automatically true merely because it was imported.

Chimera ARC is a separate wrapper for integrating ARC Core into a project. Its `.chimera` file is intended for indexes, logs, hashes and other service information. Format, versioning, concurrency, recovery, portability and what is reproducible are not decided. Do not equate this file with the current prototype SQLite workspace, which also stores observations and relations.

The original Python prototype is kept intact for compatibility. It has not yet been split into ARC components and Chimera ARC; the ARC package and CLI are renamed, while the former package remains a compatibility alias. Stable APIs and migration of existing workspaces are future work. The concepts described in historical material, including QDS, remain concepts rather than additional declared components.
