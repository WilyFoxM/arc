"""Conservative, read-only comparison of native instruction evidence."""
import itertools
import json
import re
from ..core import EvidenceReader


def _address(value):
    if not isinstance(value, str) or not re.fullmatch(r'(?:0[xX])?[0-9a-fA-F]+', value):
        raise ValueError('instruction address must be hexadecimal')
    return int(value, 16)


def _view(row, limit, offset=0):
    source=row['source']; kind=row['kind']; data=row['data']; options=row['options']
    if not isinstance(data,dict) or not isinstance(options,dict):
        raise ValueError('observation data and snapshot options must be objects')
    if source=='ghidra' and kind=='ghidra':
        verification=data.get('verification') or {}
        address_offset=options.get('address_offset')
        if type(address_offset) is not int or verification.get('byte_match_status')!='matched' or verification.get('address_mapping_status')!='byte_verified':
            raise ValueError('Ghidra observation requires byte-verified mapping and integer address offset')
        binary_sha=options.get('executable_sha256'); space='ghidra'
    elif source=='capstone' and kind=='disassembly':
        address_offset=0; binary_sha=row.get('input_sha256'); space='elf_va'
        if data.get('address_mapping_status')!='elf_program_headers' or data.get('byte_match_status')!='read_from_binary':
            raise ValueError('Capstone observation requires ELF-mapped binary bytes')
    else:
        raise ValueError('observation must be Ghidra instructions or Capstone disassembly')
    if not isinstance(binary_sha,str) or not re.fullmatch(r'[0-9a-fA-F]{64}',binary_sha):
        raise ValueError('binary SHA-256 is missing or invalid')
    instructions=data.get('instructions')
    if not isinstance(instructions,list): raise ValueError('missing instruction list')
    parsed={}
    for index,ins in enumerate(instructions):
        if not isinstance(ins,dict): raise ValueError('instruction must be an object')
        address=_address(ins.get('address')); normalized=address-address_offset
        if normalized<0: raise ValueError('address offset produces negative ELF VA')
        try: raw=bytes.fromhex(ins['bytes'])
        except (KeyError,ValueError,TypeError) as exc: raise ValueError('invalid instruction bytes') from exc
        if not raw: raise ValueError('empty instruction bytes')
        if normalized in parsed: raise ValueError('duplicate normalized instruction address')
        parsed[normalized]={'original_address':ins['address'],'elf_va':hex(normalized),'bytes':raw.hex(),'instruction_index':index}
    ordered=sorted(parsed)
    selected=ordered[offset:offset+limit]
    next_offset=offset+len(selected) if offset+len(selected)<len(ordered) else None
    return {'observation_id':row['id'],'entity_id':row['entity_id'],'snapshot_id':row['snapshot_id'],
            'source':source,'version':row.get('version'),'input_sha256':row.get('input_sha256'),
            'binary_sha256':binary_sha.lower(),'source_address_space':space,'address_offset':address_offset,
            'verification':data.get('verification'),'decode_complete':data.get('decode_complete'),
            'range_boundary_status':data.get('range_boundary_status','unverified'),
            'limitations':row.get('limitations',[]),'total_instructions':len(ordered),
            'selected_instructions':len(selected),'instruction_offset':offset,'next_instruction_offset':next_offset,
            'truncated':offset>0 or next_offset is not None,
            'instructions':{a:parsed[a] for a in selected}}


MAX_RESPONSE_BYTES = 65536


def _size(value):
    # ensure_ascii matches Python's default JSON encoding and bounds UTF-8 bytes.
    return len(json.dumps(value, ensure_ascii=True).encode('utf-8'))


def _views(reader, entity_id, observation_ids, instruction_limit):
    if not isinstance(entity_id,str) or not re.fullmatch(r'native:0x[0-9a-fA-F]+',entity_id) or reader.entity(entity_id) is None:
        raise ValueError('entity must be an existing native address')
    if (not isinstance(observation_ids,list) or not 2<=len(observation_ids)<=10 or
            any(type(i) is not int or i<0 for i in observation_ids) or len(set(observation_ids))!=len(observation_ids)):
        raise ValueError('select 2..10 distinct non-negative observation IDs')
    if type(instruction_limit) is not int or not 1<=instruction_limit<=1000:
        raise ValueError('instruction_limit must be 1..1000')
    views=[]
    for ident in observation_ids:
        row=reader.observation(ident)
        if row is None: raise ValueError('unknown observation')
        if row['entity_id']!=entity_id: raise ValueError('observation does not belong to selected native entity')
        views.append(_view(row,instruction_limit))
    return views


def _categories(left, right):
    l=left['instructions']; r=right['instructions']; common=sorted(l.keys() & r.keys())
    same=[a for a in common if l[a]['bytes']==r[a]['bytes']]
    different=[a for a in common if l[a]['bytes']!=r[a]['bytes']]
    return {'matches':same,'mismatches':different,'left_only':sorted(l.keys()-r.keys()),'right_only':sorted(r.keys()-l.keys())}


def _detail(left, right, category, address):
    if category=='left_only': return left['instructions'][address]
    if category=='right_only': return right['instructions'][address]
    return {'elf_va':hex(address),'left':left['instructions'][address],'right':right['instructions'][address]}


def compare_native_instructions(reader: EvidenceReader, entity_id: str, observation_ids: list[int], instruction_limit: int=256) -> dict:
    """Return bounded counters and a small global sample of differences."""
    views=_views(reader,entity_id,observation_ids,instruction_limit)
    sources=[{k:v[k] for k in ('observation_id','source','binary_sha256','source_address_space','address_offset',
             'total_instructions','selected_instructions','next_instruction_offset','truncated')} for v in views]
    for source in sources:
        source['provenance_tool']='get_observations'
    pairs=[]; pending=[]
    for left,right in itertools.combinations(views,2):
        pair={'left_observation_id':left['observation_id'],'right_observation_id':right['observation_id']}
        if left['binary_sha256']!=right['binary_sha256']:
            pair.update(status='not_compared',reason='binary_sha256_mismatch')
        else:
            cats=_categories(left,right)
            pair.update(status='compared',match_count=len(cats['matches']),mismatch_count=len(cats['mismatches']),
                        left_only_count=len(cats['left_only']),right_only_count=len(cats['right_only']),
                        truncated=left['truncated'] or right['truncated'], samples=[])
            for category in ('mismatches','left_only','right_only'):
                for address in cats[category]: pending.append((pair,left,right,category,address))
        pairs.append(pair)
    result={'entity_id':entity_id,'sources':sources,'comparisons':pairs,'detail_tool':'compare_native_evidence_page',
            'samples_truncated':False,'response_budget_bytes':MAX_RESPONSE_BYTES,
            'notice':'Compared instruction bytes at normalized ELF VA within selected data only. This does not confirm function boundaries, semantics, managed identity or independent evidence; one-sided addresses are not proof of missing code.'}
    if _size(result)>MAX_RESPONSE_BYTES: raise ValueError('comparison metadata exceeds response budget')
    for pair,left,right,category,address in pending[:8]:
        detail={'category':category,**_detail(left,right,category,address)}
        pair['samples'].append(detail)
        if _size(result)>MAX_RESPONSE_BYTES:
            pair['samples'].pop(); break
    result['samples_truncated']=sum(len(p.get('samples',[])) for p in pairs)<len(pending)
    return result


def compare_native_instruction_page(reader: EvidenceReader, entity_id: str, observation_ids: list[int],
                                    category: str='matches', offset: int=0, limit: int=50,
                                    instruction_limit: int=256) -> dict:
    """Page one pair and category; byte budget includes all returned provenance."""
    if len(observation_ids)!=2: raise ValueError('page requires exactly two observations')
    if category not in ('matches','mismatches','left_only','right_only'): raise ValueError('invalid category')
    if type(offset) is not int or offset<0 or type(limit) is not int or not 1<=limit<=100:
        raise ValueError('offset must be non-negative and limit 1..100')
    left,right=_views(reader,entity_id,observation_ids,instruction_limit)
    if left['binary_sha256']!=right['binary_sha256']: raise ValueError('binary_sha256_mismatch')
    addresses=_categories(left,right)[category]
    if offset>len(addresses): raise ValueError('offset exceeds result length')
    result={'entity_id':entity_id,'observation_ids':observation_ids,'binary_sha256':left['binary_sha256'],
            'source_address_spaces':[left['source_address_space'],right['source_address_space']],
            'address_offsets':[left['address_offset'],right['address_offset']],
            'category':category,'offset':offset,'total':len(addresses),'items':[],
            'next_offset':offset if offset<len(addresses) else None,'response_budget_bytes':MAX_RESPONSE_BYTES,
            'selection_truncated':left['truncated'] or right['truncated'],
            'provenance_tool':'get_observations'}
    for address in addresses[offset:offset+limit]:
        result['items'].append(_detail(left,right,category,address))
        result['next_offset']=offset+len(result['items']) if offset+len(result['items'])<len(addresses) else None
        if _size(result)>MAX_RESPONSE_BYTES:
            result['items'].pop()
            result['next_offset']=offset+len(result['items'])
            break
    if _size(result)>MAX_RESPONSE_BYTES or (not result['items'] and offset<len(addresses)):
        raise ValueError('individual comparison detail exceeds response budget; inspect source observation')
    return result
