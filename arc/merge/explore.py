"""Bounded enumeration of explicitly reproducible native dependency paths."""
from collections import deque
from .dataflow import trace_call_result
from .instructions import _address, _size, MAX_RESPONSE_BYTES


def explore_call_result(reader, observation_id, call_address, target_call_address='',
                        max_paths=8, max_runs=64, max_instructions=128):
    if type(max_paths) is not int or not 1<=max_paths<=16: raise ValueError('max_paths must be 1..16')
    if type(max_runs) is not int or not 1<=max_runs<=128: raise ValueError('max_runs must be 1..128')
    target=_address(target_call_address) if target_call_address else None
    # Use one immutable observation for every replay; a concurrent workspace update must not
    # make different paths refer to different source material.
    row=reader.observation(observation_id)
    class FrozenReader:
        def observation(self, ident): return row if ident==observation_id else None
    frozen=FrozenReader()
    frontier=deque([{}]); paths=[]; runs=0; depth_limited=0; provenance=None
    while frontier and len(paths)<max_paths and runs<max_runs:
        choices=frontier.popleft()
        trace=trace_call_result(frozen,observation_id,call_address,max_instructions,choices)
        runs+=1
        if provenance is None:
            provenance={k:trace[k] for k in ('entity_id','snapshot_id','binary_sha256','rule',
                                              'decode_complete','range_boundary_status')}
        undecided=next((edge for edge in trace['conditional_edges'] if edge['decision_source']=='default'),None)
        if undecided is not None:
            if len(choices)>=32:
                depth_limited+=1; continue
            branch=hex(_address(undecided['basis']['elf_va']))
            # Breadth-first enumeration makes the budget behavior deterministic.
            for edge in ('fallthrough','taken'):
                frontier.append({**choices,branch:edge})
            continue
        matches=[use for use in trace['call_uses']
                 if target is None or _address(use['basis']['elf_va'])==target]
        samples=[]
        for use in matches[:4]:
            basis=use['basis']
            samples.append({'elf_va':basis['elf_va'],'instruction_index':basis['instruction_index'],
                            'basis_pointer':basis['basis_pointer'],
                            'argument_register_candidates':use['argument_register_candidates']})
        paths.append({'branch_choices':choices,'stop_reason':trace['stop_reason'],
                      'examined_instructions':trace['examined_instructions'],
                      'matching_call_use_count':len(matches),'matching_call_uses':samples,
                      'matching_call_uses_truncated':len(samples)<len(matches)})
    exhausted=not frontier and depth_limited==0
    result={'observation_id':observation_id,'call_address':hex(_address(call_address)),
            'target_call_address':hex(target) if target is not None else None,
            'provenance':provenance,'paths':paths,'trace_runs':runs,'frontier_count':len(frontier),
            'branch_depth_limited_count':depth_limited,'search_exhausted':exhausted,
            'contradictory_paths':sum(p['stop_reason']=='contradictory_branch_constraints' for p in paths),
            'limit_reached':bool(frontier) or depth_limited>0,
            'max_paths':max_paths,'max_runs':max_runs,'max_instructions':max_instructions,
            'full_trace_tool':'trace_native_call_result',
            'notice':'Only bounded syntactic paths are explored. Re-run each branch_choices with the full trace tool. Exhaustion covers this limited tracer, not all control flow, path feasibility or runtime behavior.'}
    if _size(result)>MAX_RESPONSE_BYTES: raise ValueError('path summary exceeds response budget; reduce max_paths')
    return result
