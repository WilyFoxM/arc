"""Bounded x64 control transfer inventory for a stored PE native body."""
import json
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_IMM


def control_transfers(db, observation_id, offset=0, limit=25):
    if type(offset) is not int or offset<0 or type(limit) is not int or not 1<=limit<=100: raise ValueError('invalid pagination')
    row=db.execute("select snapshot_id,entity_id,data from observations where id=? and kind='native_body'",(observation_id,)).fetchone()
    if row is None: raise ValueError('native body observation not found')
    body=json.loads(row['data'])
    if body.get('architecture')!='x86_64' or body.get('address_space')!='pe_rva': raise ValueError('requires PE x86-64 native body')
    boundary=body.get('boundary') or {}; start=int(boundary['start'],0) if boundary.get('source')=='pe_exception_directory' else None
    end=int(boundary['end_exclusive'],0) if start is not None else None
    decoder=Cs(CS_ARCH_X86,CS_MODE_64); decoder.detail=True; transfers=[]
    for i,record in enumerate(body.get('instructions',[])):
        instructions=list(decoder.disasm(bytes.fromhex(record['bytes']),int(record['address'],0)))
        if len(instructions)!=1 or instructions[0].size!=record['size']: raise ValueError('recorded instruction cannot be decoded')
        ins=instructions[0]
        if ins.mnemonic not in ('call','jmp'): continue
        immediate=ins.operands[0].imm if len(ins.operands)==1 and ins.operands[0].type==X86_OP_IMM else None
        if ins.mnemonic=='jmp' and immediate is not None and start is not None and start<=immediate<end: continue
        kind=('direct_call' if immediate is not None else 'indirect_call') if ins.mnemonic=='call' else (
            'indirect_jump_unresolved' if immediate is None else 'external_jump_candidate' if start is not None else 'jump_boundary_unknown')
        target=hex(immediate) if immediate is not None else None; names=[]; count=0
        if immediate is not None and immediate>=0:
            eid='native-address:'+body['binary_sha256']+':pe_rva:'+target
            count=db.execute("select count(*) from relations where snapshot_id=? and target_id=? and kind='candidate_native_address'",(body['native_snapshot_id'],eid)).fetchone()[0]
            names=[dict(x) for x in db.execute("select e.id,e.name,r.id as relation_id from relations r join entities e on e.id=r.source_id where r.snapshot_id=? and r.target_id=? and r.kind='candidate_native_address' order by r.id limit 5",(body['native_snapshot_id'],eid))]
        transfers.append({'instruction_index':i,'address':record['address'],'bytes':record['bytes'],'mnemonic':ins.mnemonic,
                          'operands':ins.op_str,'kind':kind,'target_pe_rva':target,'candidate_methods':names,'candidate_method_count':count,
                          'candidate_methods_truncated':count>len(names)})
    if offset>len(transfers): raise ValueError('offset exceeds result length')
    result={'observation_id':observation_id,'snapshot_id':row['snapshot_id'],'entity_id':row['entity_id'],
            'address_space':'pe_rva','total':len(transfers),'offset':offset,'items':[],
            'next_offset':offset if offset<len(transfers) else None,
            'notice':'Names and tail calls are candidates; indirect targets, reachability, boundary completeness and behavior are unverified.'}
    for value in transfers[offset:offset+limit]:
        result['items'].append(value); result['next_offset']=offset+len(result['items']) if offset+len(result['items'])<len(transfers) else None
        if len(json.dumps(result,ensure_ascii=True).encode())>60000:
            result['items'].pop(); result['next_offset']=offset+len(result['items']); break
    if not result['items'] and offset<len(transfers): raise ValueError('transfer exceeds page budget')
    return result
