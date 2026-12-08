"""Read source-scoped call-site inventories without resolving symbol identity."""
import json
from .instructions import _view


def call_sites(reader, observation_id, callee='', target='', offset=0, limit=25):
    if type(offset) is not int or offset<0 or type(limit) is not int or not 1<=limit<=100:
        raise ValueError('offset must be non-negative and limit 1..100')
    row=reader.observation(observation_id)
    if row is None: raise ValueError('unknown observation')
    if (row['source'],row['kind']) in (('rewind','rewind_csharp'),('csharp-source','csharp_source')):
        if target: raise ValueError('target applies only to native evidence')
        if not isinstance(callee,str) or len(callee)>256: raise ValueError('invalid callee')
        values=[c for c in row['data']['calls'] if not callee or c['callee']==callee]
        scope='lexical_csharp'; basis='source character spans'; binary=row['options']['binary_sha256']
        notice='Lexical calls and uses are source syntax, not bound symbols, execution counts, or verified semantics.'
    elif row['source']=='capstone' and row['kind']=='disassembly':
        if callee: raise ValueError('callee applies only to source evidence')
        view=_view(row,1000)
        if view['total_instructions']>1000: raise ValueError('native observation exceeds 1000 instructions; import a bounded range')
        try: address=int(target,0) if target else None
        except ValueError as exc: raise ValueError('target must be a hexadecimal address') from exc
        if address is not None and address<0: raise ValueError('target must be non-negative')
        values=[]
        for index,ins in enumerate(row['data']['instructions']):
            if ins.get('mnemonic')!='bl': continue
            operands=ins.get('operands') or []
            immediate=operands[0].get('immediate') if operands and isinstance(operands[0],dict) else None
            if type(immediate) is not int or (address is not None and immediate!=address): continue
            values.append({'elf_va':ins['address'],'target_elf_va':hex(immediate),'bytes':ins['bytes'],
                           'instruction_index':index,'basis_pointer':f'/instructions/{index}'})
        scope='native_direct_bl'; basis='ELF-mapped instruction bytes'; binary=view['binary_sha256']
        notice='Direct call sites in the selected range only; targets, boundaries and runtime execution counts are not independently established.'
    else: raise ValueError('observation must be Rewind or imported C# source, or Capstone disassembly')
    if offset>len(values): raise ValueError('offset exceeds result length')
    out={'observation_id':observation_id,'entity_id':row['entity_id'],'snapshot_id':row['snapshot_id'],
         'source':row['source'],'binary_sha256':binary,'scope':scope,'basis':basis,'total':len(values),
         'offset':offset,'items':[],'next_offset':offset if offset<len(values) else None,
         'provenance_tool':'get_observations','notice':notice}
    for value in values[offset:offset+limit]:
        out['items'].append(value); out['next_offset']=offset+len(out['items']) if offset+len(out['items'])<len(values) else None
        if len(json.dumps(out,ensure_ascii=True).encode())>65536:
            out['items'].pop(); out['next_offset']=offset+len(out['items']); break
    if len(json.dumps(out,ensure_ascii=True).encode())>65536 or (not out['items'] and offset<len(values)):
        raise ValueError('call detail exceeds response budget; inspect source observation')
    return out
