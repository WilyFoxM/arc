# ARC Bridge: initial evidence writer contract

The Ghidra and Capstone bridges produce source-scoped `Snapshot`, `Entity`, `Observation` and `Relation` records. They accept an `EvidenceWriter`; neither bridge receives a SQLite connection or sends SQL. The current CLI supplies `SQLiteEvidenceWriter`. The contract is experimental and may change.

```python
from contextlib import closing
from arc.bridge import ghidra, capstone
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.store import connect

with closing(connect("analysis.sqlite")) as db:
    writer = SQLiteEvidenceWriter(db)
    with db:  # the caller owns the transaction
        ghidra.ghidra(writer, "ghidra-export.json", address_offset=0x100000,
                      binary="libil2cpp.so")
        capstone.capstone(writer, "libil2cpp.so", 0x1000, 32)
```

The addresses and offset above are illustrative, not defaults. Ghidra checks the reported binary SHA-256 and exported instruction bytes before recording evidence. Capstone checks the explicit ELF VA and byte count. Both ask the writer for native binary hashes already in the workspace and reject conflicting known values. Neither check proves function identity, semantic correctness or completeness.

An implementation of `EvidenceWriter` must provide snapshot creation and repeat-import detection, entity, observation and relation writes, and known native binary hashes. The caller must provide atomic transaction behavior where required: the bridges do not begin, commit or roll back a transaction. The writer must preserve distinct source observations and candidate relations, and must not silently overwrite evidence. The SQLite implementation uses the prototype snapshot ID and repeat-import rules; the protocol does not yet define a portable ID algorithm, concurrent write semantics or schema evolution. It is not a plugin discovery or process execution API.

The Ghidra exporter is `ghidra_scripts/ArcExport.java`; the Ghidra bridge imports its saved JSON rather than starting Ghidra. Capstone runs in-process. The MCP and metadata/auxiliary importers still use the SQLite schema; ARC Merge, automatic identity resolution, Rewind and Chimera are not implemented by this contract.

For sources read into a fixed byte buffer before snapshot creation, `Snapshot.input_sha256` carries that buffer's raw SHA-256. Writers must preserve this supplied hash rather than reread the path; the path may change. Rewind and C# source bridges use this contract and separately record the normalized source text hash. Adapters which do not provide this field still use their writer's existing path-hashing behavior.
