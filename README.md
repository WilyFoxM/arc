# ARC — Abstract Representation of Code

ARC is an experimental system for collecting and querying code-analysis evidence from different tools. It keeps source observations, candidate relationships, provenance and uncertainty together so that an agent or investigator can navigate from metadata to native code and reconstructed source.

## What works today

- **ARC Core** stores snapshots, entities, observations, relations and claims in a SQLite workspace. Complete input files can also be stored in hash-verified chunks.
- **ARC Bridge** imports Ghidra exports, disassembles with Capstone, imports r2unity metadata and runs separately installed Rewind per assembly. Other importers accept C# and ILSpy output.
- **ARC Merge** compares selected evidence and indexes candidate method addresses, source declarations, lifted methods and direct native calls. Associations and disagreements remain attributable to their sources.
- **ARC Query/Context** exposes a read-only MCP server with bounded method context, evidence packets, pagination and reference checks.
- **Roslyn checks** compile individual source observations or recovered assembly source groups and retain diagnostics and reference hashes. Compilation is not behavioral equivalence.

[Chimera ARC](https://github.com/WilyFoxM/chimera-arc) is a separate project-integration wrapper. Its project inventory is experimental; `.chimera` persistence and shareable recipes are concepts, not yet implemented.

## Get started

Python 3.10+ is required. From the repository root:

```powershell
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt
.venv/Scripts/python -m unittest discover -s tests -v
.venv/Scripts/python -m arc init workspace.sqlite
.venv/Scripts/python -m arc serve workspace.sqlite
```

The MCP server is read-only; CLI commands import evidence. Run `python -m arc --help` and `python -m arc COMMAND --help` for command arguments. Keep databases, generated output, original binaries and other private project data out of version control.

An IL2CPP batch workflow, optional .NET 10 helpers and Rewind setup are described in [IL2CPP analysis](docs/il2cpp-workflow.md). Rewind, r2unity, Ghidra and any game inputs are installed or supplied separately; ARC does not distribute them. Roslyn checks require an installed .NET SDK and suitable reference assemblies.

## Scope and limitations

ARC is a prototype, not a stable public schema or a complete game reconstruction system. Native addresses and source/IL associations are candidates. AArch64 slices bounded by adjacent entries are not verified function bodies; direct-call indexing does not resolve indirect calls. Rewind-emitted managed IL is a reconstructed candidate, not original IL or Rewind's internal SSA. A completed tool run does not mean every method was recovered, compiles or behaves correctly.

Read [architecture](docs/architecture.md), [prototype status](docs/prototype.md), [Bridge contract](docs/bridge-contract.md), [Rewind Bridge](docs/rewind-bridge.md), [compile checks](docs/compile-check.md), [Core claims](docs/core-claims.md) and [Merge comparison](docs/merge-comparison.md) for precise scope and provenance rules.

## License

MIT; see [LICENSE](LICENSE). External tools and dependencies have their own licenses.
