"""Recognize a bounded AArch64 load/compare/boolean-return sequence."""
import re
from capstone import arm64_const as arm64
from .instructions import _view

CONDITIONS={arm64.ARM64_CC_GT:('gt','signed'),arm64.ARM64_CC_GE:('ge','signed'),
 arm64.ARM64_CC_LT:('lt','signed'),arm64.ARM64_CC_LE:('le','signed'),
 arm64.ARM64_CC_HI:('gt','unsigned'),arm64.ARM64_CC_HS:('ge','unsigned'),
 arm64.ARM64_CC_LO:('lt','unsigned'),arm64.ARM64_CC_LS:('le','unsigned'),
 arm64.ARM64_CC_EQ:('eq','equality'),arm64.ARM64_CC_NE:('ne','equality')}


def _alias(reg):
    if reg=='fp': return 29
    if reg=='lr': return 30
    m=re.fullmatch(r'[wx](\d+)',reg or '')
    return int(m.group(1)) if m else None


def _stack_restore(ins, protected):
    if ins.get('mnemonic') not in ('ldr','ldp'): return False
    ops=ins.get('operands')
    if not isinstance(ops,list): return False
    mem=[op.get('memory') for op in ops if isinstance(op,dict) and isinstance(op.get('memory'),dict)]
    if len(mem)!=1 or mem[0].get('base')!='sp' or mem[0].get('index'): return False
    writes=ins.get('registers_written')
    if not isinstance(writes,list) or any(_alias(reg) in protected or reg=='nzcv' for reg in writes): return False
    return True


def load_compare_return(reader, observation_id, load_address, max_instructions=16):
    if type(max_instructions) is not int or not 4<=max_instructions<=64: raise ValueError('max_instructions must be 4..64')
    row=reader.observation(observation_id)
    if row is None: raise ValueError('unknown observation')
    view=_view(row,1000)
    if row['source']!='capstone' or row['options'].get('architecture')!='aarch64': raise ValueError('requires AArch64 Capstone observation')
    if view['total_instructions']>1000: raise ValueError('observation exceeds 1000 instructions')
    try: address=int(load_address,0)
    except (TypeError,ValueError) as exc: raise ValueError('invalid load address') from exc
    ins=row['data']['instructions']; start=next((i for i,x in enumerate(ins) if int(x['address'],16)==address),None)
    if start is None: raise ValueError('load address is not in observation')
    result={'observation_id':observation_id,'snapshot_id':row['snapshot_id'],'entity_id':row['entity_id'],
            'binary_sha256':view['binary_sha256'],'status':'not_matched','load_address':hex(address),
            'rule':'aarch64-load-compare-cset-return-v1',
            'notice':'A bounded local instruction pattern on one fallthrough path, not field identity, path feasibility, full control flow or behavioral equivalence.'}
    seq=ins[start:start+max_instructions]
    if any(int(item['address'],16)!=address+4*i or item.get('size')!=4 for i,item in enumerate(seq)):
        result['reason']='noncontiguous_or_invalid_instruction'; return result
    first=seq[0]; ops=first.get('operands') or []
    if first.get('mnemonic')!='ldr' or len(ops)!=2 or first.get('writeback'):
        result['reason']='unsupported_load'; return result
    dst=ops[0].get('register'); mem=ops[1].get('memory') or {}; index=_alias(dst)
    if not re.fullmatch(r'w(?:[0-9]|[12][0-9]|30)',dst or '') or not re.fullmatch(r'x(?:[0-9]|[12][0-9]|30)',mem.get('base') or '') or mem.get('index') or type(mem.get('displacement')) is not int:
        result['reason']='unsupported_load_operands'; return result
    cursor=1
    while cursor<len(seq) and _stack_restore(seq[cursor],{index,0}): cursor+=1
    if cursor>=len(seq): result['reason']='compare_not_found'; return result
    cmp=seq[cursor]; cop=cmp.get('operands') or []
    if cmp.get('mnemonic')!='cmp' or len(cop)!=2 or cop[0].get('register')!=dst or type(cop[1].get('immediate')) is not int or cop[1].get('extension') or (cop[1].get('shift') or {}).get('value',0):
        result['reason']='unsupported_compare'; return result
    if cursor+1>=len(seq): result['reason']='cset_not_found'; return result
    cset=seq[cursor+1]; sop=cset.get('operands') or []; condition=CONDITIONS.get(cset.get('condition'))
    if cset.get('mnemonic')!='cset' or len(sop)!=1 or sop[0].get('register')!='w0' or condition is None:
        result['reason']='unsupported_cset'; return result
    ret=cursor+2
    while ret<len(seq) and _stack_restore(seq[ret],{0}): ret+=1
    if ret>=len(seq) or seq[ret].get('mnemonic')!='ret': result['reason']='return_not_found'; return result
    def basis(item): return {'address':item['address'],'bytes':item['bytes'],'mnemonic':item['mnemonic']}
    guard=None
    if start>0:
        prev=ins[start-1]; pop=prev.get('operands') or []
        if int(prev['address'],16)+4==address and prev.get('mnemonic')=='cbz' and len(pop)==2 and pop[0].get('register')==mem['base'] and type(pop[1].get('immediate')) is int and pop[1]['immediate']>=0 and pop[1]['immediate']!=address:
            guard={'instruction':basis(prev),'edge':'fallthrough','constraint':'base_nonzero','taken_target':hex(pop[1]['immediate'])}
    result.update({'status':'matched','expression':{'kind':'comparison','operator':condition[0],'comparison':condition[1],
        'width_bits':32,'left':{'kind':'memory_load','base_register':mem['base'],'displacement':mem['displacement'],'width_bits':32},
        'right':cop[1]['immediate'],'return_register':'w0'},'guard':guard,
        'basis':{'load':basis(first),'compare':basis(cmp),'cset':basis(cset),'return':basis(seq[ret])},
        'assumptions':['Sequential fallthrough from the selected load to return; preceding guard, if present, follows fallthrough.',
                       'The loaded memory and stack restoration addresses are readable. No field name, object type or null exception behavior is inferred.']})
    return result
