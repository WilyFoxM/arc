"""Conservative AArch64 address chains from explicitly selected 64-bit loads."""
from .dataflow import _reg, _branch_zero_constraint
from .instructions import _address, _view, _size, MAX_RESPONSE_BYTES


def _load(ins):
    """Only plain LDR Xt,[Xn,#imm], without indexing or writeback."""
    ops=ins.get('operands')
    if ins.get('mnemonic')!='ldr' or ins.get('writeback') is not False or not isinstance(ops,list) or len(ops)!=2:
        return None
    if not all(isinstance(op,dict) for op in ops): return None
    dst=_reg(ops[0].get('register')); mem=ops[1].get('memory')
    if not dst or dst[1]!=64 or not isinstance(mem,dict): return None
    base=_reg(mem.get('base')); offset=mem.get('displacement')
    if not base or base[1]!=64 or mem.get('index') is not None or type(offset) is not int: return None
    if any(op.get('extension') or (op.get('shift') or {}).get('value') for op in ops): return None
    return dst,base,offset


def trace_memory_chain(reader, observation_id, load_address, max_instructions=64, branch_choices=None):
    """Track address-based loads along one explicitly selected branch path."""
    if type(max_instructions) is not int or not 1<=max_instructions<=128:
        raise ValueError('max_instructions must be 1..128')
    if branch_choices is None: branch_choices={}
    if not isinstance(branch_choices,dict) or len(branch_choices)>32:
        raise ValueError('branch_choices must be an object with at most 32 addresses')
    choices={}
    for key,value in branch_choices.items():
        address_key=_address(key)
        if address_key in choices or value not in ('taken','fallthrough'):
            raise ValueError('branch choices must have unique hexadecimal addresses and taken/fallthrough values')
        choices[address_key]=value
    row=reader.observation(observation_id)
    if row is None or row.get('source')!='capstone' or row.get('kind')!='disassembly':
        raise ValueError('an existing Capstone disassembly observation is required')
    if row.get('options',{}).get('architecture')!='aarch64': raise ValueError('AArch64 evidence is required')
    view=_view(row,1000)
    if view['total_instructions']>1000: raise ValueError('observation exceeds 1000 instructions')
    instructions=row['data']['instructions']; address=_address(load_address)
    positions={_address(ins['address']):i for i,ins in enumerate(instructions)}
    if address not in positions: raise ValueError('unknown load address')
    selected=instructions[positions[address]]; initial=_load(selected)
    if not initial or address%4 or len(bytes.fromhex(selected['bytes']))!=4:
        raise ValueError('selected instruction must be a plain 64-bit AArch64 LDR without writeback or indexing')
    def basis(index):
        ins=instructions[index]
        return {'elf_va':ins['address'],'instruction_index':index,'basis_pointer':f'/instructions/{index}',
                'bytes':ins['bytes'],'mnemonic':ins['mnemonic'],'op_str':ins.get('op_str')}
    base_reg=selected['operands'][1]['memory']['base']
    steps=[{'id':0,'kind':'selected_base_register','register':base_reg,'at_instruction':basis(positions[address])}]
    tracked={initial[1][0]:0}; cursor=address; examined=0; last=max(positions); stop='end_of_observation'
    visited=set(); used_choices=set(); branches=[]; constraints=[]; transfer=None
    while True:
        if cursor in visited: stop='loop_detected'; break
        if cursor not in positions:
            stop='end_of_observation' if cursor==last+4 else 'noncontiguous_instruction'; break
        if examined>=max_instructions: stop='instruction_limit'; break
        index=positions[cursor]; ins=instructions[index]
        if cursor%4 or len(bytes.fromhex(ins['bytes']))!=4: stop='noncontiguous_instruction'; break
        groups=ins.get('groups'); writes=ins.get('registers_written'); ops=ins.get('operands')
        if not isinstance(groups,list) or not isinstance(writes,list) or not isinstance(ops,list):
            stop='missing_instruction_detail'; break
        mnemonic=ins.get('mnemonic','').lower()
        visited.add(cursor)
        conditional=(mnemonic in ('cbz','cbnz','tbz','tbnz') or
                     mnemonic.startswith('b.') and mnemonic not in ('b.al','b.nv'))
        if conditional:
            edge=choices.get(cursor)
            immediate=ops[-1].get('immediate') if ops and isinstance(ops[-1],dict) else None
            target=immediate if type(immediate) is int and immediate>=0 else None
            branches.append({'basis':basis(index),'assumed_edge':edge,
                             'taken_target':hex(target) if target is not None else None})
            examined+=1
            if edge is None: stop='branch_choice_required'; break
            used_choices.add(cursor)
            if _branch_zero_constraint(mnemonic,ops,edge,tracked,basis(index),constraints):
                stop='contradictory_branch_constraints'; break
            if edge=='taken':
                if target is None or target%4: stop='unresolved_branch_target'; break
                if target not in positions: stop='branch_target_outside_observation'; break
                cursor=target
            else: cursor+=4
            continue
        if 'jump' in groups or 'call' in groups or 'ret' in groups or mnemonic in ('b','br','blr','bl','ret','eret','brk','hlt','svc','hvc','smc','udf'):
            transfer={'basis':basis(index),'candidate_argument_registers':[
                {'register':'x'+str(n),'value_id':tracked[n],
                 'constraint_ids':[item['id'] for item in constraints if item['value_id']==tracked[n]]} for n in range(8) if n in tracked] if mnemonic in ('b','br','bl','blr') else []}
            stop='control_transfer'; break
        previous=dict(tracked)
        for name in writes:
            reg=_reg(name)
            if reg: tracked.pop(reg[0],None)
        for op in ops:
            if isinstance(op,dict) and type(op.get('access')) is int and op['access']&2:
                reg=_reg(op.get('register'))
                if reg: tracked.pop(reg[0],None)
        load=_load(ins)
        if load and load[1][0] in previous:
            dst,base,offset=load
            steps.append({'id':len(steps),'kind':'load64','base_value_id':previous[base[0]],
                          'base_register':ops[1]['memory']['base'],'offset_bytes':offset,
                          'destination_register':ops[0]['register'],'basis':basis(index)})
            tracked[dst[0]]=steps[-1]['id']
        elif mnemonic=='mov' and len(ops)==2 and all(isinstance(o,dict) for o in ops):
            dst=_reg(ops[0].get('register')); src=_reg(ops[1].get('register'))
            if dst and src and dst[1]==src[1]==64 and src[0] in previous and all(
                not op.get('extension') and not (op.get('shift') or {}).get('value') for op in ops):
                steps.append({'id':len(steps),'kind':'copy64','source_value_id':previous[src[0]],
                              'source_register':ops[1]['register'],'destination_register':ops[0]['register'],'basis':basis(index)})
                tracked[dst[0]]=steps[-1]['id']
        examined+=1; cursor+=4
        if not tracked: stop='no_tracked_registers'; break
    result={'observation_id':observation_id,'entity_id':row['entity_id'],'snapshot_id':row['snapshot_id'],
            'binary_sha256':view['binary_sha256'],'decode_complete':view['decode_complete'],
            'range_boundary_status':view['range_boundary_status'],'rule':'aarch64-load-address-chain-selected-path-v3',
            'steps':steps,'conditional_edges':branches,'branch_constraints':constraints,'control_transfer':transfer,
            'unused_branch_choices':[hex(a) for a in sorted(set(choices)-used_choices)],
            'examined_instructions':examined,'stop_reason':stop,
            'notice':'Selected-path address-based load relationships only. Loaded values, field identity, pointer validity, reachability and behavior are unknown. Only direct zero/nonzero branch constraints on the same tracked value and width are checked; other conditions and memory aliases are not evaluated. A branch is not necessarily a call.'}
    if _size(result)>MAX_RESPONSE_BYTES: raise ValueError('chain exceeds response budget; choose a smaller instruction limit')
    return result
