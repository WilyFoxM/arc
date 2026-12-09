"""ARC Merge: explicit, bounded comparison of source observations."""
from .instructions import compare_native_instructions, compare_native_instruction_page
from .claims import index_instruction_claims, inspect_instruction_claims

from .calls import call_sites

from .dataflow import trace_call_result

from .explore import explore_call_result

from .memory import trace_memory_chain

from .call_comparison import compare_call_sites

from .call_claims import index_call_claims, list_call_claims, get_call_claim

from .call_associations import associate_call_claims, list_call_associations
