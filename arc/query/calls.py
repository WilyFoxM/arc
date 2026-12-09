"""Bounded query over explicitly indexed call-site evidence and candidate links."""
import re
from ..merge.instructions import _address, _size, MAX_RESPONSE_BYTES

SECTION_BYTES=18000


def _short(value, limit):
    if not isinstance(value,str): return value
    return value if len(value)<=limit else value[:limit]+'…'


def call_context(reader, entity_id, binary_sha256, callee, native_target,
                 source_offset=0, native_offset=0, association_offset=0, limit=10):
    if not isinstance(entity_id,str) or len(entity_id)>512 or reader.entity(entity_id) is None:
        raise ValueError('existing entity ID required')
    if not isinstance(binary_sha256,str) or not re.fullmatch(r'[0-9a-fA-F]{64}',binary_sha256):
        raise ValueError('binary_sha256 must be a SHA-256 hex string')
    if not isinstance(callee,str) or not callee or len(callee)>256: raise ValueError('exact C# callee required')
    if not isinstance(native_target,str) or len(native_target)>18: raise ValueError('invalid native target')
    target=_address(native_target)
    if target>0xffffffffffffffff: raise ValueError('native target must fit in 64 bits')
    if type(limit) is not int or not 1<=limit<=50 or any(type(x) is not int or x<0 for x in (source_offset,native_offset,association_offset)):
        raise ValueError('offsets must be non-negative and limit 1..50')
    sha=binary_sha256.lower(); target=hex(target)
    pages=reader.filtered_call_context(entity_id,sha,callee,target,source_offset,native_offset,association_offset,limit)
    result={'entity_id':entity_id,'binary_sha256':sha,'source_callee':callee,'native_target_elf_va':target,
            'mapping_status':'user_selected_unverified','coverage':'indexed_claims_only_unknown_completeness',
            'sections':{},'response_budget_bytes':MAX_RESPONSE_BYTES,
            'details':{'claim':'call_claim','associations':'call_associations','observation':'get_observations'},
            'notice':'Filters and associations are user-selected candidates. Static sites, indexed coverage, source/native identity and behavioral equivalence are not proven. Each section has an independent continuation offset.'}
    for name in ('source','native','associations'):
        page=pages[name]; items=[]
        for item in page['items']:
            if name=='associations':
                value=item['value']; basis=item['basis']
                summary={'claim_id':item['id'],'status':value['status'],
                         'source_claim_id':value['source_claim_id'],'native_claim_id':value['native_claim_id'],
                         'asserted_by':basis['asserted_by'],'reason':basis['reason']}
            else:
                value=item['value']; basis=item['basis']
                summary={'claim_id':item['id'],'observation_id':item['observation_id'],'snapshot_id':item['snapshot_id'],
                         'source':_short(item['source'],128),'version':_short(item['version'],128),
                         'location_space':item['location_space'],'location':item['location'],
                         'basis_pointer':basis['observation_pointer']}
                if name=='source':
                    use=value['result_use']
                    summary.update(source_role=_short(item.get('source_role'),128),source_label=_short(item.get('source_label'),256),
                                   line=value['line'],argument_count=len(value['arguments']),
                                   result_use={'kind':use.get('kind'),'argument_index':use.get('argument_index')})
                else:
                    summary.update(bytes=basis.get('bytes'),arguments_status=value['arguments_status'],
                                   result_use_status=value['result_use_status'])
            items.append(summary)
            if _size(items)>SECTION_BYTES:
                items.pop(); break
        if page['items'] and not items: raise ValueError('one context item exceeds section budget; use call_claims or call_associations')
        next_offset=page['offset']+len(items) if len(items)<len(page['items']) or page['next_offset'] is not None else None
        result['sections'][name]={'items':items,'offset':page['offset'],'next_offset':next_offset,'truncated':next_offset is not None}
    if _size(result)>MAX_RESPONSE_BYTES: raise ValueError('context exceeds response budget; reduce limit')
    return result
