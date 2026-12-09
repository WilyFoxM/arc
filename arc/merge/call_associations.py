"""Explicit candidate links between source and native call-site claims."""
import hashlib
import json
import re
from ..core import Claim
from .instructions import MAX_RESPONSE_BYTES, _size

RULE='call-site-user-association/v1'


def associate_call_claims(reader, writer, source_claim_id, native_claim_id, reason=''):
    for value in (source_claim_id,native_claim_id):
        if not isinstance(value,str) or not re.fullmatch(r'[0-9a-f]{64}',value):
            raise ValueError('claim IDs must be lowercase SHA-256 identifiers')
    if not isinstance(reason,str) or len(reason)>512: raise ValueError('reason must be at most 512 characters')
    source=reader.call_claim(source_claim_id); native=reader.call_claim(native_claim_id)
    if source is None or native is None: raise ValueError('both call-site claims must exist')
    if source['value'].get('form')!='lexical_csharp' or native['value'].get('form')!='native_direct_bl':
        raise ValueError('association requires a lexical C# claim and a native direct-BL claim')
    if source['entity_id']!=native['entity_id']: raise ValueError('claims must belong to the same entity')
    if source['binary_sha256']!=native['binary_sha256']: raise ValueError('claims must reference the same binary SHA-256')
    value={'status':'candidate','source_claim_id':source_claim_id,'native_claim_id':native_claim_id,
           'source_target':source['value']['target'],'native_target':native['value']['target']}
    basis={'asserted_by':'user','reason':reason,'source_observation_id':source['observation_id'],
           'native_observation_id':native['observation_id'],'source_claim_id':source_claim_id,
           'native_claim_id':native_claim_id}
    fields=[RULE,source['entity_id'],source['observation_id'],'call.association',source['location_space'],
            source['location'],source['binary_sha256'],value,basis]
    ident=hashlib.sha256(json.dumps(fields,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    record=Claim(ident,source['entity_id'],source['observation_id'],'call.association',source['location_space'],
                 source['location'],source['binary_sha256'],value,basis,RULE)
    added=writer.claim(record)
    return {'id':ident,'added':added,'status':'candidate','source_claim_id':source_claim_id,
            'native_claim_id':native_claim_id,
            'notice':'This association was user-declared; it does not prove target identity, execution or behavioral equivalence.'}


def list_call_associations(reader, entity_id, binary_sha256, offset=0, limit=25):
    if not isinstance(entity_id,str) or reader.entity(entity_id) is None: raise ValueError('unknown entity')
    if not isinstance(binary_sha256,str) or not re.fullmatch(r'[0-9a-fA-F]{64}',binary_sha256): raise ValueError('binary_sha256 must be a SHA-256 hex string')
    if type(offset) is not int or offset<0 or type(limit) is not int or not 1<=limit<=100: raise ValueError('offset must be non-negative and limit 1..100')
    page=reader.call_associations(entity_id,binary_sha256.lower(),offset,limit)
    result={'entity_id':entity_id,'binary_sha256':binary_sha256.lower(),'offset':offset,'items':[],
            'next_offset':offset if page['items'] else page['next_offset'],
            'truncated':True,'response_budget_bytes':MAX_RESPONSE_BYTES,
            'notice':'Associations are user-declared candidates, not proven identities. Follow claim IDs with call_claim to inspect both bases.'}
    for item in page['items']:
        entry={'id':item['id'],'rule':item['rule'],'value':item['value'],'basis':item['basis']}
        result['items'].append(entry)
        result['next_offset']=offset+len(result['items']) if (len(result['items'])<len(page['items']) or page['next_offset'] is not None) else None
        if _size(result)>MAX_RESPONSE_BYTES:
            result['items'].pop(); result['next_offset']=offset+len(result['items']); break
    if _size(result)>MAX_RESPONSE_BYTES or (page['items'] and not result['items']): raise ValueError('association exceeds response budget')
    result['truncated']=result['next_offset'] is not None
    return result
