# ARC Merge: references and address mapping research

This note records design inputs, not an implemented Merge engine. Existing Ghidra and Capstone adapters import observations into the prototype SQLite workspace. References extracted by an analyzer are evidence from that analyzer, not automatically verified program semantics.

## Existing mechanisms to use

- [radare2 analysis](https://book.rada.re/analysis/code_analysis.html) exposes references to/from addresses and analysis results. A Bridge can import these as source-attributed observations; their presence does not automatically settle identity across binaries or backends.
- [r2unity](https://github.com/radareorg/r2unity) parses IL2CPP metadata and attempts to correlate managed entities with native pointers. Its mappings need to preserve their input build, source, resolution method and uncertainty.
- Ghidra exposes [address spaces and image-base-aware mappings](https://ghidra.re/ghidra_docs/api/ghidra/program/database/map/AddressMapDB.html) and [program relocation information](https://ghidra.re/ghidra_docs/api/ghidra/program/model/listing/Program.html). Image-base adjustment and ELF relocation processing are distinct operations; one constant offset cannot safely represent every address space or loaded pointer.

## Lessons from a real IL2CPP trial

A bounded ARM64 radare2 analysis produced a CFG and a cross-reference whose instruction bytes were checked against the ELF. The range was supplied from an existing method map; it was not independently discovered by radare2. In that same trial an r2unity release produced two wrong and five missing mappings among seven selected entrypoints, despite exit code zero. This applies to that particular release and input, not all versions or methods. Binary/metadata hashes, tool versions, ABI, command options, bounds and raw results matter when assessing the output.

The Ghidra prototype has previously needed an explicit address offset; it checks the input binary hash and every exported instruction byte before accepting an import. Byte agreement supports the mapping of those instructions, but does not prove method identity, semantic correctness or the function boundary. A cross-reference can remain unresolved or point to a candidate. P-code is an interpretation derived from the same analysis, not an independent vote.

## Requirements to test before implementation

- Preserve source and destination addresses in their original spaces as well as a normalized address, with input identity and the transformation used. Keep ELF file offsets, ELF virtual addresses, Ghidra addresses, relocated images and runtime pointers distinct.
- Keep source-specific references, their kind and scope; record incomplete analysis and unresolved targets rather than inventing edges. Preserve targets within a function as distinct addresses rather than silently treating every target as its entry point.
- Associate observations across tools only under explicit conditions, retaining evidence and alternatives. A hash, address or name by itself does not prove managed/native method identity; support shared native bodies.
- Preserve conflicting mappings, failed checks and analysis versions. Matching instruction bytes does not prove boundaries or behavior; an external branch is not automatically a confirmed tail call.
- Validate against wrong-offset, wrong-binary, mismatched-byte, ambiguous-identity and incomplete-reference cases as well as successful examples. Do not equate return code zero with correct attribution.

The first byte-comparison slice is described in [Merge comparison](merge-comparison.md). General relocation handling, reference reconciliation and persisted merge decisions remain to be designed and implemented. No radare2 or r2unity code was incorporated by this note.
