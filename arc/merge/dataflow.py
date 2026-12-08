"""Bounded AArch64 call-result dependency hypotheses over an explicitly selected path."""
import re
from .instructions import _address, _view, _size, MAX_RESPONSE_BYTES


def _reg(value):
    if not isinstance(value, str): return None
    value=value.lower()
    if value=='fp': return 29, 64
    if value=='lr': return 30, 64
    match=re.fullmatch(r'([wx])([0-9]|[12][0-9]|30)',value)
    if not match: return None
    return int(match.group(2)), 32 if match.group(1)=='w' else 64


def _branch_zero_constraint(mnemonic, operands, edge, values, evidence, constraints):
    """Record only exact same-value, same-width CBZ/CBNZ zero constraints."""
    if mnemonic not in ('cbz','cbnz') or edge not in ('taken','fallthrough') or not operands or not isinstance(operands[0],dict):
        return False
    register=operands[0].get('register'); parsed=_reg(register)
    if not parsed or parsed[0] not in values: return False
    relation='zero' if (mnemonic=='cbz') == (edge=='taken') else 'nonzero'
    value_id=values[parsed[0]]; width=parsed[1]
    conflict=next((item for item in constraints if item['value_id']==value_id and
                   item['width_bits']==width and item['relation']!=relation),None)
    item={'id':len(constraints),'value_id':value_id,'register':register,'width_bits':width,
          'relation':relation,'basis':evidence,'assumed_edge':edge}
    if conflict is not None: item['contradicts_constraint_id']=conflict['id']
    constraints.append(item)
    return conflict is not None


def trace_call_result(reader, observation_id, call_address, max_instructions=128, branch_choices=None):
    """Follow conservative dependencies along one explicitly selected branch path."""
    if type(max_instructions) is not int or not 1<=max_instructions<=128:
        raise ValueError('max_instructions must be 1..128')
    if branch_choices is None: branch_choices={}
    if not isinstance(branch_choices,dict) or len(branch_choices)>32:
        raise ValueError('branch_choices must be an object with at most 32 addresses')
    choices={}
    for key,value in branch_choices.items():
        address=_address(key)
        if address in choices or value not in ('taken','fallthrough'):
            raise ValueError('branch choices must have unique hexadecimal addresses and taken/fallthrough values')
        choices[address]=value
    row=reader.observation(observation_id)
    if row is None or row.get('source')!='capstone' or row.get('kind')!='disassembly':
        raise ValueError('an existing Capstone disassembly observation is required')
    if row.get('options',{}).get('architecture')!='aarch64': raise ValueError('AArch64 evidence is required')
    view=_view(row,1000)
    if view['total_instructions']>1000: raise ValueError('observation exceeds 1000 instructions')
    instructions=row['data']['instructions']; start_address=_address(call_address)
    indices=[i for i,ins in enumerate(instructions) if _address(ins['address'])==start_address]
    if len(indices)!=1: raise ValueError('call address must identify exactly one instruction')
    start=indices[0]; first=instructions[start]
    if first.get('mnemonic') not in ('bl','blr'): raise ValueError('selected instruction must be a BL or BLR call')
    if start_address%4 or len(bytes.fromhex(first['bytes']))!=4: raise ValueError('selected call must be a four-byte aligned AArch64 instruction')
    def basis(index):
        ins=instructions[index]
        return {'elf_va':ins['address'],'instruction_index':index,'basis_pointer':f'/instructions/{index}',
                'bytes':ins['bytes'],'mnemonic':ins.get('mnemonic'),'op_str':ins.get('op_str')}
    # x0 is only a potential return value under the explicitly assumed ABI.
    values={0:0}; steps=[{'id':0,'kind':'assumed_call_result','register':'x0','basis':basis(start)}]
    calls=[]; intervening=[]; branches=[]; constraints=[]; stop='end_of_observation'; examined=0
    address_to_index={_address(ins['address']):i for i,ins in enumerate(instructions)}
    final_address=max(address_to_index)
    cursor=start_address+4; visited={start_address}; used_choices=set()
    while True:
        if cursor in visited:
            stop='loop_detected'; break
        if cursor not in address_to_index:
            stop='end_of_observation' if cursor==final_address+4 else 'noncontiguous_instruction'; break
        if examined>=max_instructions:
            stop='instruction_limit'; break
        i=address_to_index[cursor]; ins=instructions[i]; addr=cursor
        if addr%4 or len(bytes.fromhex(ins['bytes']))!=4:
            stop='noncontiguous_instruction'; break
        visited.add(addr); cursor=addr+4; examined+=1
        mnemonic=ins.get('mnemonic','').lower(); groups=ins.get('groups'); writes=ins.get('registers_written'); operands=ins.get('operands')
        if not isinstance(groups,list) or not isinstance(writes,list) or not isinstance(operands,list):
            stop='missing_instruction_detail'; break
        if mnemonic in ('bl','blr'):
            intervening.append(basis(i))
            candidates=[{'register':'x'+str(n),'value_id':values[n]} for n in range(8) if n in values]
            if candidates: calls.append({'basis':basis(i),'argument_register_candidates':candidates})
            values={n:v for n,v in values.items() if 19<=n<=28}
            if not values: stop='no_tracked_registers'; break
            continue
        conditional=(mnemonic in ('cbz','cbnz','tbz','tbnz') or mnemonic.startswith('b.') and mnemonic not in ('b.al','b.nv'))
        if conditional:
            choice=choices.get(addr,'fallthrough')
            if addr in choices: used_choices.add(addr)
            immediate=operands[-1].get('immediate') if operands and isinstance(operands[-1],dict) else None
            target=immediate if type(immediate) is int and immediate>=0 else None
            edge={'basis':basis(i),'assumed_edge':choice,
                  'decision_source':'explicit' if addr in choices else 'default',
                  'taken_target':hex(target) if target is not None else None}
            branches.append(edge)
            if _branch_zero_constraint(mnemonic,operands,choice,values,basis(i),constraints):
                stop='contradictory_branch_constraints'; break
            if choice=='taken':
                if target is None or target%4:
                    stop='unresolved_branch_target'; break
                if target not in address_to_index:
                    stop='branch_target_outside_observation'; break
                cursor=target
            continue
        if 'jump' in groups or 'ret' in groups or mnemonic in ('ret','eret','br','b','brk','hlt','svc','hvc','smc','udf'):
            stop='control_transfer'; break
        # Any unrecognised write invalidates the register; only exact supported operations propagate.
        previous=dict(values)
        for register in writes:
            parsed=_reg(register)
            if parsed: values.pop(parsed[0],None)
        for operand in operands:
            if isinstance(operand,dict) and operand.get('access',0)&2:
                parsed=_reg(operand.get('register'))
                if parsed: values.pop(parsed[0],None)
        simple=(len(operands)>=2 and all(isinstance(op,dict) for op in operands) and
                all(not op.get('extension') and not (op.get('shift') or {}).get('value') for op in operands))
        if simple and mnemonic in ('mov','and'):
            dest=_reg(operands[0].get('register')); src=_reg(operands[1].get('register'))
            valid=(dest is not None and src is not None and src[0] in previous and dest[1]==src[1])
            if mnemonic=='mov': valid=valid and len(operands)==2
            else: valid=valid and len(operands)==3 and type(operands[2].get('immediate')) is int
            if valid:
                step={'id':len(steps),'kind':'copy' if mnemonic=='mov' else 'bit_and_immediate',
                      'source_value_id':previous[src[0]],'source_register':operands[1]['register'],
                      'destination_register':operands[0]['register'],'width_bits':dest[1],'basis':basis(i)}
                if mnemonic=='and': step['immediate']=operands[2]['immediate']
                steps.append(step); values[dest[0]]=step['id']
        if not values: stop='no_tracked_registers'; break
    result={'observation_id':observation_id,'entity_id':row['entity_id'],'snapshot_id':row['snapshot_id'],
            'binary_sha256':view['binary_sha256'],'decode_complete':view['decode_complete'],
            'range_boundary_status':view['range_boundary_status'],'rule':'aarch64-call-result-selected-path-v4',
            'steps':steps,'conditional_edges':branches,'branch_constraints':constraints,'intervening_calls':intervening,'call_uses':calls,'examined_instructions':examined,
            'stop_reason':stop,'unused_branch_choices':[hex(a) for a in sorted(set(choices)-used_choices)],'remaining_registers':['x'+str(n) for n in sorted(values)],
            'assumptions':['Selected call returns an integer-like value in x0 under AAPCS64.',
                           'Every listed conditional branch follows its selected edge; unspecified branches take fallthrough.',
                           'Every intervening call returns and preserves x19-x28 under AAPCS64.'],
            'notice':'Only direct zero/nonzero branch constraints on the same tracked value and width are checked. A bounded selected-path dependency hypothesis, not verified reachability, actual arguments, symbol identity, or behavioral equivalence. Memory and unrecognised operations are not tracked.'}
    if _size(result)>MAX_RESPONSE_BYTES: raise ValueError('trace exceeds response budget; choose a smaller instruction limit')
    return result
