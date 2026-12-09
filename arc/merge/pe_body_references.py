"""Index direct PE calls and possible field displacements with explicit uncertainty."""
import json
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM
from ..core import Observation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter


def index_body_references(db, body_id, layout_id=None):
    row=db.execute("select entity_id,snapshot_id,data from observations where id=? and kind='native_body'",(body_id,)).fetchone()
    if row is None: raise ValueError('native body observation not found')
    body=json.loads(row['data'])
    if body.get('address_space')!='pe_rva' or body.get('architecture')!='x86_64': raise ValueError('PE x86-64 body required')
    layout=None
    if layout_id is not None:
        lrow=db.execute("select data from observations where id=? and kind='pe_field_layout_candidate'",(layout_id,)).fetchone()
        if lrow is None: raise ValueError('field layout observation not found')
        layout=json.loads(lrow['data'])
        if layout.get('binary_sha256')!=body.get('binary_sha256'): raise ValueError('field layout binary differs')
        snap=db.execute('select options from snapshots where id=?',(body['native_snapshot_id'],)).fetchone()
        options=json.loads(snap['options'])
        if layout.get('metadata_snapshot_id')!=options.get('metadata_snapshot_id'): raise ValueError('field layout metadata differs')
        method='r2unity-method:'+options['metadata_sha256']+':'+str(body['method_index'])
        m=db.execute("select data from observations where snapshot_id=? and entity_id=? and kind='metadata_method_candidate'",(body['native_snapshot_id'],method)).fetchone()
        if not m or json.loads(m['data'])['declaring_type_id']!='r2unity-type:'+options['metadata_sha256']+':'+str(layout['type_index']):
            raise ValueError('field layout does not belong to candidate declaring type')
    decoder=Cs(CS_ARCH_X86,CS_MODE_64); decoder.detail=True; calls=[]; memory=[]
    for ins in body['instructions']:
        decoded=list(decoder.disasm(bytes.fromhex(ins['bytes']),int(ins['address'],0)))
        if len(decoded)!=1 or decoded[0].size!=ins['size']: raise ValueError('recorded instruction cannot be decoded')
        inst=decoded[0]
        if inst.mnemonic=='call' and len(inst.operands)==1 and inst.operands[0].type==X86_OP_IMM:
            target=hex(inst.operands[0].imm); eid='native-address:'+body['binary_sha256']+':pe_rva:'+target
            count=db.execute("select count(*) from relations where snapshot_id=? and target_id=? and kind='candidate_native_address'",(body['native_snapshot_id'],eid)).fetchone()[0]
            candidates=db.execute("select source_id,id from relations where snapshot_id=? and target_id=? and kind='candidate_native_address' order by id limit 25",(body['native_snapshot_id'],eid)).fetchall()
            calls.append({'instruction':ins['address'],'target':target,'target_entity_id':eid if count else None,
                          'candidate_methods':[dict(x) for x in candidates],'candidate_method_count':count,'truncated':count>25})
        for operand in inst.operands:
            if operand.type!=X86_OP_MEM: continue
            mem=operand.mem; fields=[]
            if layout:
                fields=[{'field_index':f['field_index'],'name':f['name'],'offset':f['offset']} for f in layout['fields']
                        if f.get('storage')=='instance' and f.get('offset')==mem.disp and mem.base and not mem.index]
            if fields:
                memory.append({'instruction':ins['address'],'displacement':mem.disp,'base_register':inst.reg_name(mem.base),
                               'width_bytes':operand.size,'candidate_fields':fields,
                               'notice':'Equal displacement only; register origin, object type and access semantics are not established.'})
    data={'body_observation_id':body_id,'layout_observation_id':layout_id,'calls':calls,'field_displacement_matches':memory,
          'notice':'Direct call targets and equal displacements are candidates, not proof of method identity, object identity, call completeness or field access.'}
    writer=SQLiteEvidenceWriter(db)
    sid=writer.snapshot(Snapshot('pe-body-references',None,options={'body_observation_id':body_id,'layout_observation_id':layout_id,'rule_version':1},limitations=[data['notice']]))
    if not writer.has_snapshot_data(sid): writer.observation(Observation(sid,row['entity_id'],'pe_body_references',data,'observation:'+str(body_id)))
    return {'snapshot_id':sid,'calls':len(calls),'field_displacement_matches':len(memory)}
