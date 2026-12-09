# ARC Core: initial call-site claims

`call-claims-index` derives persisted, source-attributed `call.site` claims from **one explicitly selected observation**:

```text
python -m arc call-claims-index workspace.sqlite 123 --offset 0 --limit 500
```

The command returns the number added, already present and `next_offset`. The caller owns the transaction; rerunning the same selection is idempotent. For Rewind and imported C#, offsets count extracted lexical calls. For Capstone they count address-sorted native instructions, and only direct AArch64 `bl` instructions with a decoded immediate generate claims. An instruction page can therefore produce zero claims and still have a next page. Persisting a subset does not index the whole observation.

Every claim has its source observation ID, binary SHA-256, rule version, location space and basis pointer into the observation. C# claims retain the lexical callee, argument expressions, syntactic result-use description, source span and user-declared attribution status. Native claims retain the direct target ELF VA, original instruction bytes and recorded mapping provenance; their arguments and result use are explicitly unknown. The source and native location spaces are different, and no association between their targets is automatically inferred. Imported C#'s binary association is user-declared.

The read-only MCP tool `call_claims(entity_id, binary_sha256, offset, limit)` returns bounded summaries and a continuation offset. `call_claim(claim_id)` returns one complete claim, including source arguments, if it fits the 65536-byte JSON response budget. If a single claim is too large, use `get_observation_page` and its basis pointer. `get_observations` gives the original snapshot provenance. Query absence or an exhausted page only describes currently indexed claims: it is not proof of complete coverage, reachability, actual calls or correctness. Count/offset paging assumes the indexed data is not changed between requests.

The current layer indexes lexical C# calls and native direct BL sites only. It does not resolve overloaded or dynamic calls, indirect or tail calls, native argument registers, call-result dataflow, semantic conflicts or automatic C#-to-native identity. These require explicit subsequent rules and evidence; a stored claim is an observation-derived assertion, not a final decision.

## Explicit candidate associations

After indexing the relevant observations, `call_claims` supplies the two claim IDs. Record an explicit candidate with:

```text
python -m arc call-associate workspace.sqlite <source-claim-id> <native-claim-id> --reason "why this is a candidate"
```

The operation requires a lexical C# claim and a native direct-BL claim for the same entity and recorded binary SHA-256. It stores a separate `call.association` claim with both claim IDs, both observation IDs, the provided reason and `asserted_by: user`; it does not modify either input. Repeating the exact assertion is idempotent. Different sources or reasons create separate candidates; several source sites may point to the same native site. The entity and source/binary attribution may themselves be unverified, and equal hashes do not validate them.

`call_associations(entity_id, binary_sha256, offset, limit)` returns bounded, paginated candidates. Use `call_claim` on each referenced claim ID and `get_observations` to inspect the two original bases. Associations are hypotheses supplied by the caller, not automatically verified symbol identity, behavioral equivalence or evidence that two syntactic sites execute the same number of times. No automatic decision or conflict resolution is performed.

## Bounded call evidence context

`call_evidence_context` is a read-only MCP view over **already indexed** claims. Supply `entity_id`, `binary_sha256`, the exact lexical C# `callee`, and `native_target` ELF VA. The response has independently paged `source`, `native`, and `associations` sections, with claim IDs, observation/snapshot identifiers and basis pointers. C# entries include the declared source role when available; native entries include instruction bytes. Association entries include both claim IDs, candidate status and the user-provided reason. Follow claim IDs with `call_claim` for complete argument and basis details.

Use `source_offset`, `native_offset`, and `association_offset` independently with the corresponding `next_offset`; `limit` is per section (1–50). Each section has its own byte budget and reports truncation; the whole JSON response is limited to 65536 bytes. Sections in one MCP request share a SQLite read snapshot. Offsets across separate requests assume indexed claims do not change between pages.

Both filters are explicit user selections, not an automatic name-to-address match. The context includes only facts already indexed for this entity and hash; an empty or complete page is not evidence that all available observations have been indexed or that a call is absent. Associations remain user-declared candidates. Static site counts, path feasibility and behavioral equivalence are not inferred.
