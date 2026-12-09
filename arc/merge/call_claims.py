"""Index source-attributed call-site claims without resolving source/native identity."""
import hashlib
import json
import re
from ..core import Claim
from .instructions import _address, _view, _size, MAX_RESPONSE_BYTES

RULE='call-site-observation/v1'
PROPERTY='call.site'


def index_call_claims(reader, writer, observation_id, offset=0, limit=500):
    if type(offset) is not int or offset<0 or type(limit) is not int or not 1<=limit<=1000:
        raise ValueError('offset must be non-negative and limit 1..1000')
    row=reader.observation(observation_id)
    if row is None or row.get('entity_id') is None or reader.entity(row['entity_id']) is None:
        raise ValueError('observation with existing entity is required')
    data=row.get('data'); opts=row.get('options')
    if not isinstance(data,dict) or not isinstance(opts,dict): raise ValueError('invalid observation')
    source=(row['source'],row['kind']); claims=[]
    if source in (('rewind','rewind_csharp'),('csharp-source','csharp_source')):
        records=data.get('calls'); text=data.get('source'); sha=opts.get('binary_sha256')
        if not isinstance(records,list) or not isinstance(text,str): raise ValueError('missing source call data')
        if not isinstance(sha,str) or not re.fullmatch(r'[0-9a-fA-F]{64}',sha): raise ValueError('source binary SHA-256 missing or invalid')
        unit='source_calls'; space='source_char'
        for index in range(offset,min(offset+limit,len(records))):
            item=records[index]
            if not isinstance(item,dict) or not isinstance(item.get('callee'),str): raise ValueError('invalid source call')
            span=item.get('span'); args=item.get('arguments'); result_use=item.get('result_use')
            if (not isinstance(span,list) or len(span)!=2 or any(type(n) is not int for n in span)
                or not 0<=span[0]<span[1]<=len(text) or not isinstance(args,list) or not isinstance(result_use,dict)):
                raise ValueError('invalid source call span or structure')
            if not text[span[0]:span[1]].startswith(item['callee']): raise ValueError('source call span does not match callee')
            value={'form':'lexical_csharp','target':{'space':'source_text','name':item['callee']},
                   'arguments':args,'result_use':result_use,'line':item.get('line')}
            basis={'observation_pointer':f'/calls/{index}','source_pointer':'/source',
                   'source_span':span,'method_selection':opts.get('source_selection'),
                   'attribution_status':opts.get('attribution_status','unknown')}
            claims.append((space,f'{span[0]}:{span[1]}',value,basis))
    elif source==('capstone','disassembly'):
        if opts.get('architecture')!='aarch64': raise ValueError('Capstone AArch64 evidence is required')
        view=_view(row,limit,offset); sha=view['binary_sha256']; records=data['instructions']; unit='native_instructions'; space='elf_va'
        # _view sorts by address and supplies the original observation index for every selected instruction.
        for ins in view['instructions'].values():
            index=ins['instruction_index']; original=records[index]
            if original.get('mnemonic')!='bl': continue
            operands=original.get('operands')
            if not isinstance(operands,list) or not operands or not isinstance(operands[0],dict) or type(operands[0].get('immediate')) is not int:
                raise ValueError('BL requires a decoded immediate target')
            target=operands[0]['immediate']
            if target<0: raise ValueError('invalid BL target')
            value={'form':'native_direct_bl','target':{'space':'elf_va','address':hex(target)},
                   'arguments_status':'unknown','result_use_status':'unknown'}
            basis={'observation_pointer':f'/instructions/{index}', 'bytes':ins['bytes'],
                   'address_mapping_status':'elf_program_headers','byte_match_status':'read_from_binary'}
            claims.append((space,ins['elf_va'],value,basis))
    else: raise ValueError('observation must be imported C# or Capstone disassembly')
    if offset>len(records): raise ValueError('offset exceeds source length')
    sha=sha.lower(); added=reused=0
    for space,location,value,basis in claims:
        fields=[RULE,row['entity_id'],observation_id,PROPERTY,space,location,sha,value,basis]
        ident=hashlib.sha256(json.dumps(fields,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
        claim=Claim(ident,row['entity_id'],observation_id,PROPERTY,space,location,sha,value,basis,RULE)
        if writer.claim(claim): added+=1
        else: reused+=1
    end=min(offset+limit,len(records))
    return {'entity_id':row['entity_id'],'observation_id':observation_id,'unit':unit,'offset':offset,
            'next_offset':end if end<len(records) else None,'total_items':len(records),
            'added':added,'already_present':reused,'rule':RULE,
            'notice':'Only source-scoped observations are indexed. Site identity, source/native mapping, execution and semantic equivalence are not established.'}


def list_call_claims(reader, entity_id, binary_sha256, offset=0, limit=25):
    if not isinstance(entity_id,str) or reader.entity(entity_id) is None: raise ValueError('unknown entity')
    if not isinstance(binary_sha256,str) or not re.fullmatch(r'[0-9a-fA-F]{64}',binary_sha256): raise ValueError('binary_sha256 must be a SHA-256 hex string')
    if type(offset) is not int or offset<0 or type(limit) is not int or not 1<=limit<=100: raise ValueError('offset must be non-negative and limit 1..100')
    page=reader.call_claims(entity_id,binary_sha256.lower(),offset,limit)
    result={'entity_id':entity_id,'binary_sha256':binary_sha256.lower(),'offset':offset,'items':[],
            'next_offset':offset if page['items'] else page['next_offset'],
            'detail_tool':'get_observations','response_budget_bytes':MAX_RESPONSE_BYTES,'truncated':True,
            'notice':'Indexed source-scoped call observations only; absent results do not prove absence, and no source/native identity or behavioral equivalence is inferred.'}
    for item in page['items']:
        value=item['value']; target=value['target']
        summary={'id':item['id'],'observation_id':item['observation_id'],'snapshot_id':item['snapshot_id'],
                 'source':item['source'],'version':item['version'],'rule':item['rule'],
                 'location_space':item['location_space'],'location':item['location'],'form':value['form'],
                 'target':target,'basis_pointer':item['basis']['observation_pointer']}
        if value['form']=='lexical_csharp':
            summary.update(argument_count=len(value['arguments']),result_use=value['result_use'],line=value['line'])
        else: summary.update(arguments_status=value['arguments_status'],result_use_status=value['result_use_status'])
        result['items'].append(summary)
        result['next_offset']=offset+len(result['items']) if (len(result['items'])<len(page['items']) or page['next_offset'] is not None) else None
        if _size(result)>MAX_RESPONSE_BYTES:
            result['items'].pop(); result['next_offset']=offset+len(result['items']); break
    if _size(result)>MAX_RESPONSE_BYTES or (page['items'] and not result['items']): raise ValueError('call claim summary exceeds response budget; inspect source observation')
    result['truncated']=result['next_offset'] is not None
    return result


def get_call_claim(reader, claim_id):
    if not isinstance(claim_id,str) or not re.fullmatch(r'[0-9a-f]{64}',claim_id):
        raise ValueError('claim_id must be a lowercase SHA-256 identifier')
    item=reader.call_claim(claim_id)
    if item is None: raise ValueError('unknown call claim')
    result={'claim':item,'response_budget_bytes':MAX_RESPONSE_BYTES,
            'notice':'This source-scoped claim is not a resolved source/native identity or proof of behavior.'}
    if _size(result)>MAX_RESPONSE_BYTES: raise ValueError('claim detail exceeds response budget; inspect the source observation with get_observation_page')
    return result
