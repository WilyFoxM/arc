# ARC — Abstract Representation of Code

ARC is a planned representation of code and its relationships, bringing together observations from multiple analysis backends while retaining their provenance, alternatives, and uncertainty. ARC is not limited to decompiler output.

## Ecosystem

- **ARC Core**: the shared representation and contracts for entities, relationships, representations, evidence, and provenance.
- **ARC Merge**: aggregate results from different backends and other sources without silently erasing disagreements.
- **ARC Query/Context**: select relevant information and construct bounded responses for consumers, preserving evidence and limitations.
- **ARC Bridge**: integrate backends. Initial targets are Ghidra, Capstone, and Rewind; [Rewind IL2CPP Decompiler](https://github.com/ratman-bit/Rewind-IL2CPP-Decompiler) C# output can be imported as source evidence.
- [**Chimera ARC**](https://github.com/WilyFoxM/chimera-arc): planned project integration wrapper and `.chimera` service state.

The architecture and component boundaries are a direction, not a claim that independent implementations or stable APIs already exist. QDS and other previously discussed ideas remain concepts.

## Existing experimental prototype

The `arc` Python package contains the existing experimental prototype. It combines source observations and service data in a SQLite workspace and exposes read-only MCP tools. Its current boundaries do **not** yet implement the ARC Core / Chimera ARC separation.

The Ghidra exporter and Capstone importer require separately installed tools and compatible inputs; the prototype also includes ILSpy and native-dossier importers. Rewind C# output can be imported, but ARC does not run Rewind. Input and method associations may be candidates, not verified identities. See [architecture](docs/architecture.md) and [prototype](docs/prototype.md).

Ghidra ARC Bridge and Capstone ARC Bridge are available as prototype modules under `arc.bridge`. Ghidra requires a previously exported JSON and matching ELF; Capstone disassembles an explicitly specified AArch64 ELF range. Both write records through the Core `EvidenceWriter` interface. The CLI supplies the SQLite implementation; other storage implementations must provide the same operations and transactional behavior. The Ghidra export script is `ghidra_scripts/ArcExport.java`.

The initial ARC Merge operation, `compare_native_evidence` over MCP, compares explicitly selected Ghidra and Capstone instruction observations for one native entity. It verifies the recorded binary hashes match, normalizes Ghidra addresses using the recorded byte-verified mapping and reports byte matches, mismatches and one-sided addresses with provenance. It does not create identity links or establish semantic equivalence. See [Merge comparison](docs/merge-comparison.md).

`claims-index` derives source-attributed instruction-byte claims from selected observations. MCP `instruction_claims` reports their alternatives for one binary and address without deciding which is correct. See [Core claims](docs/core-claims.md).

```powershell
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt
.venv/Scripts/python -m unittest discover -s tests -v
.venv/Scripts/python -m arc init workspace.sqlite
.venv/Scripts/python -m arc serve workspace.sqlite
```

Python 3.10+ is required. The MCP server is read-only; import is done by the CLI. Keep analysis databases and original binaries outside version control.

## License

MIT, see [LICENSE](LICENSE). Dependencies and external analysis tools have their own licenses.

Rewind C# import and source/native call-site inventory: see [Rewind Bridge](docs/rewind-bridge.md).

Roslyn C# compilation of imported evidence: see [compile check](docs/compile-check.md).
