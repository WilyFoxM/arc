# Prototype status

ARC is a working experimental codebase, not a complete reconstruction system. It stores metadata, full input artifacts, source observations, native candidate addresses and instruction slices, reconstructed IL, compile diagnostics, evidence and candidate relations in SQLite. Ghidra, Capstone, Rewind and r2unity integrations require independently obtained tools or outputs.

The MCP interface is read-only and provides bounded method context, evidence packets, candidate native calls, pagination, and response/reference checks. Some older views are bounded by item count rather than the byte size of individual observations. The CLI writes and imports evidence; some long-running imports commit in batches and must be resumed after interruption.

The implementation preserves conflicting evidence and candidate relationships but does not automatically settle identity, function boundaries or behavior. An adjacent-entry ELF slice can contain padding or multiple functions; a reconstructed managed IL body is not original IL. Roslyn checks compilation for the supplied source and reference set, not behavioral equivalence or a Unity build. See [IL2CPP workflow](il2cpp-workflow.md) for a full batch workflow and its limitations.

The SQLite workspace is ARC evidence storage, not a `.chimera` file. The separate Chimera project currently provides a project inventory and a recipe concept; it does not yet invoke ARC or implement `.chimera`.

Tests use synthetic fixtures and do not require private game inputs. Some integration tests require a separately installed .NET SDK; set `ARC_TEST_DOTNET` to the dotnet executable. Ghidra, Rewind and real binaries are required only for their corresponding actual workflows.
