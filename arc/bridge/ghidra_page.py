"""Import bounded Ghidra function pages after validating executable bytes."""
import hashlib
import json
from pathlib import Path
from .il2cpp_scan import Image
from ..core import Entity, Observation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter


def import_page(db, path, binary, analysis_status='unknown'):
    if not isinstance(analysis_status,str) or not analysis_status or len(analysis_status)>256:
        raise ValueError('invalid analysis status')
    raw=Path(path).read_bytes(); data=json.loads(raw); binary_raw=Path(binary).read_bytes()
    binary_sha=hashlib.sha256(binary_raw).hexdigest(); image=Image(binary_raw)
    if data.get('schema')!='arc.ghidra-function-page.v1': raise ValueError('invalid Ghidra page schema')
    program=data.get('program',{})
    if program.get('executable_sha256','').lower()!=binary_sha: raise ValueError('Ghidra binary hash mismatch')
    functions=data.get('functions')
    if not isinstance(functions,list) or len(functions)>100 or data.get('emitted')!=len(functions): raise ValueError('invalid page length')
    if type(data.get('offset')) is not int or data['offset']<0 or type(data.get('limit')) is not int or not 1<=data['limit']<=100 or len(functions)>data['limit']:
        raise ValueError('invalid Ghidra pagination')
    max_ins=data.get('max_instructions'); next_offset=data.get('next_offset')
    if type(max_ins) is not int or not 1<=max_ins<=10000:
        raise ValueError('invalid instruction limit')
    if next_offset is not None and (type(next_offset) is not int or len(functions)!=data['limit'] or next_offset!=data['offset']+len(functions)):
        raise ValueError('invalid next page offset')
    base=int(program['image_base'],16); native_base=min(x[0] for x in image.loads) if image.kind=='elf' else 0
    def normalized(value):
        address=int(value,16)-base+native_base
        if address<0: raise ValueError('negative normalized address')
        return address
    validated=[]
    for fn in functions:
        entry=normalized(fn['address']); ins=fn.get('instructions')
        image.offset(entry+image.base if image.kind=='pe' else entry,1,executable=True)
        if not isinstance(ins,list) or len(ins)>max_ins or type(fn.get('instructions_truncated')) is not bool: raise ValueError('invalid instruction list')
        verified=[]
        for item in ins:
            address=normalized(item['address']); expected=bytes.fromhex(item['bytes'])
            if not expected: raise ValueError('empty instruction')
            offset=image.offset(address+image.base if image.kind=='pe' else address,len(expected),executable=True)
            if binary_raw[offset:offset+len(expected)]!=expected: raise ValueError('Ghidra instruction byte mismatch')
            verified.append({**item,'normalized_address':hex(address)})
        validated.append((entry,fn,verified))
    writer=SQLiteEvidenceWriter(db)
    options={'binary_sha256':binary_sha,'address_space':image.address_space,'ghidra_image_base':hex(base),
             'page_offset':data['offset'],'page_limit':data['limit'],'next_offset':data.get('next_offset'),
             'max_instructions':data.get('max_instructions'),'analysis_status':analysis_status,
             'analysis_status_attribution':'user_declared','extractor_version':1}
    sid=writer.snapshot(Snapshot('ghidra-function-page',path,version=str(data.get('version','')),options=options,
        input_sha256=hashlib.sha256(raw).hexdigest(),limitations=[
          'Byte verification does not prove a function boundary, method identity, semantic correctness or completeness.',
          'References retain Ghidra address-space values; instruction lists can be truncated.']))
    if writer.has_snapshot_data(sid): return {'snapshot_id':sid,'status':'already_imported','functions':len(functions)}
    writer.observation(Observation(sid,None,'ghidra_page_summary',{'offset':data['offset'],
        'next_offset':data.get('next_offset'),'functions':len(functions)},'page:'+str(data['offset'])))
    for address,fn,instructions in validated:
        eid='native-address:'+binary_sha+':'+image.address_space+':'+hex(address)
        writer.entity(Entity(eid,hex(address),'binary_address',{'binary_sha256':binary_sha,'address_space':image.address_space,'address':hex(address)}))
        payload={'ghidra_entry':fn['address'],'entry':hex(address),'address_space':image.address_space,
            'name':fn.get('name'),'symbol_source':fn.get('symbol_source'),'thunk':fn.get('thunk'),
            'body_ranges':fn.get('body_ranges'),'instructions_truncated':fn.get('instructions_truncated'),
            'instructions':instructions,'byte_verification':'matched' if instructions else 'not_checked',
            'analysis_status':analysis_status,'boundary_status':'unverified'}
        writer.observation(Observation(sid,eid,'ghidra_function_page',payload,hex(address)))
    return {'snapshot_id':sid,'status':'imported','functions':len(functions),'next_offset':data.get('next_offset')}
