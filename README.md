# ARC — Abstract Representation of Code

ARC is a planned representation of code and its relationships, bringing together observations from multiple analysis backends while retaining their provenance, alternatives, and uncertainty. ARC is not limited to decompiler output.

## Ecosystem

- **ARC Core**: the shared representation and contracts for entities, relationships, representations, evidence, and provenance.
- **ARC Merge**: aggregate results from different backends and other sources without silently erasing disagreements.
- **ARC Query/Context**: select relevant information and construct bounded responses for consumers, preserving evidence and limitations.
- **ARC Bridge**: integrate backends. Initial targets are Ghidra, Capstone, and Rewind; [Rewind IL2CPP Decompiler](https://github.com/ratman-bit/Rewind-IL2CPP-Decompiler) is a target, but integration is not yet implemented.
- [**Chimera ARC**](https://github.com/WilyFoxM/chimera-arc): planned project integration wrapper and `.chimera` service state.

The architecture and component boundaries are a direction, not a claim that independent implementations or stable APIs already exist. QDS and other previously discussed ideas remain concepts.

## Existing experimental prototype

The `arc` Python package contains the existing experimental prototype, renamed from its former package name. It combines source observations and service data in a SQLite workspace and exposes read-only MCP tools. Its current boundaries do **not** yet implement the ARC Core / Chimera ARC separation. The previous `python -m deil` entry point remains available as a compatibility alias for existing scripts.

The Ghidra exporter and Capstone importer require separately installed tools and compatible inputs; the prototype also includes ILSpy and native-dossier importers. Rewind support is not implemented. Input and method associations may be candidates, not verified identities. See [architecture](docs/architecture.md) and [prototype](docs/prototype.md).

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
