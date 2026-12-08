"""Derive scoped instruction-byte claims and compare their recorded alternatives."""
import hashlib
import json
import re
from ..core import Claim, ClaimWriter, EvidenceReader
from .instructions import _address, _view

RULE='instruction-bytes/v1'


def index_instruction_claims(reader: EvidenceReader, writer: ClaimWriter, entity_id: str,
                             observation_ids: list[int], instruction_limit: int=1000, instruction_offset: int=0) -> dict:
    """Record claims from explicitly selected observations; caller owns the transaction."""
    if not isinstance(entity_id,str) or not entity_id.startswith('native:') or reader.entity(entity_id) is None:
        raise ValueError('entity must be an existing native address')
    if (not isinstance(observation_ids,list) or not 1<=len(observation_ids)<=10 or
            any(type(i) is not int or i<0 for i in observation_ids) or len(set(observation_ids))!=len(observation_ids)):
        raise ValueError('select 1..10 distinct non-negative observation IDs')
    if type(instruction_limit) is not int or not 1<=instruction_limit<=1000:
        raise ValueError('instruction_limit must be 1..1000')
    if type(instruction_offset) is not int or instruction_offset<0:
        raise ValueError('instruction_offset must be non-negative')
    views=[]
    for ident in observation_ids:
        row=reader.observation(ident)
        if row is None: raise ValueError('unknown observation')
        if row['entity_id']!=entity_id: raise ValueError('observation does not belong to selected native entity')
        views.append(_view(row,instruction_limit,instruction_offset))
    added=0; reused=0
    for view in views:
        for ins in view['instructions'].values():
            value={'bytes':ins['bytes']}
            basis={'address_pointer':'/instructions/'+str(ins['instruction_index'])+'/address',
                   'value_pointer':'/instructions/'+str(ins['instruction_index'])+'/bytes',
                   'original_address':ins['original_address'],'source_address_space':view['source_address_space'],
                   'address_offset':view['address_offset']}
            identity=[RULE,entity_id,view['observation_id'],'instruction.bytes','elf_va',ins['elf_va'],view['binary_sha256'],value,basis]
            key=hashlib.sha256(json.dumps(identity,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()).hexdigest()
            claim=Claim(key,entity_id,view['observation_id'],'instruction.bytes','elf_va',ins['elf_va'],view['binary_sha256'],value,basis,RULE)
            if writer.claim(claim): added+=1
            else: reused+=1
    return {'entity_id':entity_id,'added':added,'already_present':reused,
            'sources':[{k:v for k,v in view.items() if k!='instructions'} for view in views],
            'notice':'Claims preserve source observations and normalize addresses only; they do not prove identity, boundaries or behavior. Counts cover selected instructions.'}


def inspect_instruction_claims(reader: EvidenceReader, entity_id: str, address: str, binary_sha256: str, limit: int=100) -> dict:
    """Return alternatives at one location for a single binary; do not resolve truth."""
    if not isinstance(entity_id,str) or not entity_id.startswith('native:') or reader.entity(entity_id) is None:
        raise ValueError('entity must be an existing native address')
    address=hex(_address(address))
    if not isinstance(binary_sha256,str) or not re.fullmatch(r'[0-9a-fA-F]{64}',binary_sha256):
        raise ValueError('binary_sha256 must be a SHA-256 hex string')
    binary_sha256=binary_sha256.lower()
    page=reader.claims(entity_id,'instruction.bytes','elf_va',address,binary_sha256,limit)
    groups={}
    for item in page['items']:
        value=item['value']['bytes']
        groups.setdefault(value,[]).append(item)
    alternatives=[{'value':{'bytes':value},'claims':claims} for value,claims in sorted(groups.items())]
    status='no_claims' if not alternatives else 'one_observed_value' if len(alternatives)==1 else 'different_observed_values'
    return {'entity_id':entity_id,'property':'instruction.bytes','location_space':'elf_va','location':address,
            'binary_sha256':binary_sha256,'status':status,'alternatives':alternatives,
            'truncated':page['truncated'],'complete_for_query':not page['truncated'],
            'notice':'Alternatives reflect selected indexed source observations, not all available data or independent votes. Different bytes do not alone establish which source is correct; no identity or semantic judgment is made.'}
