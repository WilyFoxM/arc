# Prototype status

The `deil` package is a working experimental codebase, not the finished ARC architecture. It imports selected metadata, candidate address associations, native dossiers, Capstone ranges, Ghidra exports and ILSpy text into SQLite. The read-only MCP interface supports evidence inspection, bounded method packets, approximate instruction control flow and separate response/reference checks.

Address associations and imported dossier annotations remain candidates. Ghidra byte verification does not prove function boundaries, identity or semantic correctness. The CFG and tail-call hypotheses are approximations. Agent response assessment does not execute a compiler or behavior oracle. The historical database combines observations with operational state; `.chimera` is a future service-state design, not an existing compatible file format.

The tests use synthetic fixtures and do not require a game, external binary, a Ghidra installation or any private workspace. Actual use of the corresponding importers requires independently obtained inputs and tools.
