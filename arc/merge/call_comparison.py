"""Compact, explicitly associated source/native static call-site comparison."""
import re
from .calls import call_sites
from .instructions import _address, _size, MAX_RESPONSE_BYTES


def compare_call_sites(reader, source_observation_ids, native_observation_id, callee, native_target):
    if (not isinstance(source_observation_ids,list) or not 1<=len(source_observation_ids)<=5 or
        any(type(i) is not int or i<0 for i in source_observation_ids) or
        len(set(source_observation_ids))!=len(source_observation_ids)):
        raise ValueError('select 1..5 distinct source observation IDs')
    if type(native_observation_id) is not int or native_observation_id<0: raise ValueError('invalid native observation ID')
    if not isinstance(callee,str) or not callee or len(callee)>256: raise ValueError('provide an exact source callee')
    target=hex(_address(native_target))
    native=call_sites(reader,native_observation_id,target=target,limit=1)
    if native['scope']!='native_direct_bl': raise ValueError('native observation must be Capstone disassembly')
    sources=[]
    for ident in source_observation_ids:
        row=reader.observation(ident)
        if row is None: raise ValueError('unknown source observation')
        page=call_sites(reader,ident,callee=callee,limit=1)
        if page['scope']!='lexical_csharp': raise ValueError('source observation must be imported C#')
        if page['entity_id']!=native['entity_id']: raise ValueError('all observations must belong to the same entity')
        source_sha=page['binary_sha256']
        if not isinstance(source_sha,str) or not re.fullmatch(r'[0-9a-fA-F]{64}',source_sha): raise ValueError('source binary SHA-256 missing or invalid')
        if source_sha.lower()!=native['binary_sha256'].lower(): raise ValueError('binary SHA-256 mismatch')
        sample=None
        if page['items']:
            item=page['items'][0]
            sample={'span':item['span'],'line':item['line'],'result_use':item['result_use']}
        sources.append({'observation_id':ident,'snapshot_id':page['snapshot_id'],'source':row['source'],
                        'source_role':row['options'].get('artifact_role','candidate' if row['source']=='rewind' else 'unknown'),
                        'label':row['options'].get('label',''),
                        'attribution_status':row['options'].get('attribution_status','unknown'),
                        'lexical_site_count':page['total'],'first_site':sample})
    result={'entity_id':native['entity_id'],'binary_sha256':native['binary_sha256'],
            'source_callee':callee,'native_target_elf_va':target,
            'mapping_status':'user_declared_unverified','source_versions':sources,
            'native':{'observation_id':native_observation_id,'snapshot_id':native['snapshot_id'],
                      'direct_bl_site_count':native['total'],'first_site':native['items'][0] if native['items'] else None},
            'details_tool':'call_site_inventory',
            'notice':'Counts are syntactic sites within selected observations, not dynamic executions or semantic equivalence. Source-to-target mapping, method identity and C# source role are user-declared and unverified; the source binary hash is a declaration.'}
    if _size(result)>MAX_RESPONSE_BYTES: raise ValueError('comparison metadata exceeds response budget')
    return result
