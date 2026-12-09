"""Conservative PE IL2CPP metadata-registration and field-layout candidates."""
import hashlib
import json
import struct
from pathlib import Path
from .il2cpp_scan import Image, unpack
from ..core import Observation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter

PRIMITIVES={0x02:'bool',0x03:'char',0x04:'int8',0x05:'uint8',0x06:'int16',0x07:'uint16',
            0x08:'int32',0x09:'uint32',0x0a:'int64',0x0b:'uint64',0x0c:'float32',0x0d:'float64',0x0e:'string'}


def registrations(raw,image,type_count):
    needle=struct.pack('<Q',type_count); candidates=[]
    for lo,hi,off,executable in image.loads:
        if executable: continue
        pos=off; end=off+(hi-lo)
        while True:
            pos=raw.find(needle,pos,end)
            if pos<0: break
            start=pos-80; va=lo+start-off
            try:
                if va%8 or start<off or start+128>end: raise ValueError()
                words=unpack('<16Q',raw,start)
                if words[10]!=type_count or words[12]!=type_count or words[6]<type_count: raise ValueError()
                if any(words[i]>10_000_000 for i in range(0,16,2)): raise ValueError()
                for i in (1,3,5,7,9,11,13,15):
                    if words[i]: image.offset(words[i],1)
                    elif words[i-1]: raise ValueError()
                image.offset(words[7],words[6]*8);image.offset(words[11],type_count*8);image.offset(words[13],type_count*8)
                candidates.append((va,words))
            except ValueError: pass
            pos+=1
    return candidates


def import_field_layout(db,metadata_snapshot,type_index,binary,registration_rva=None):
    if type(type_index) is not int or type_index<0: raise ValueError('invalid type index')
    snap=db.execute("SELECT options FROM snapshots WHERE id=? AND source='r2unity-classes'",(metadata_snapshot,)).fetchone()
    if snap is None: raise ValueError('unknown metadata snapshot')
    opts=json.loads(snap['options']); raw=Path(binary).read_bytes(); digest=hashlib.sha256(raw).hexdigest()
    if digest!=opts.get('binary_sha256'): raise ValueError('binary hash differs from metadata snapshot')
    image=Image(raw)
    if image.kind!='pe': raise ValueError('PE x64 is required')
    type_id='r2unity-type:'+opts['metadata_sha256']+':'+str(type_index)
    row=db.execute("SELECT id,data FROM observations WHERE snapshot_id=? AND entity_id=? AND kind='r2unity_class'",(metadata_snapshot,type_id)).fetchone()
    if row is None: raise ValueError('type not found in metadata snapshot')
    klass=json.loads(row['data']); fields=klass.get('fields')
    if not isinstance(fields,list): raise ValueError('field list missing')
    count=db.execute("SELECT count(*) FROM observations WHERE snapshot_id=? AND kind='r2unity_class'",(metadata_snapshot,)).fetchone()[0]
    if type_index>=count: raise ValueError('type index outside metadata')
    matches=registrations(raw,image,count)
    if registration_rva is not None:
        requested=int(registration_rva,0) if isinstance(registration_rva,str) else registration_rva
        matches=[x for x in matches if x[0]-image.base==requested]
    if len(matches)!=1: raise ValueError('metadata registration candidates: '+str([hex(va-image.base) for va,_ in matches]))
    va,reg=matches[0]
    field_array=unpack('<Q',raw,image.offset(reg[11]+type_index*8,8))[0]
    if fields and not field_array: raise ValueError('field offset table pointer is null')
    offsets=unpack('<'+'i'*len(fields),raw,image.offset(field_array,len(fields)*4)) if fields else ()
    result=[]
    for ordinal,(field,offset) in enumerate(zip(fields,offsets)):
        typeidx=field.get('type_index')
        if type(typeidx) is not int or typeidx<0 or typeidx>=reg[6]: raise ValueError('field type index outside registration')
        type_ptr=unpack('<Q',raw,image.offset(reg[7]+typeidx*8,8))[0]
        data_ptr,bits=unpack('<QI',raw,image.offset(type_ptr,12))
        kind=(bits>>16)&255; attrs=bits&0xffff
        result.append({'field_index':field.get('index'),'name':field.get('name'),'ordinal':ordinal,
            'offset':offset if offset>=0 else None,'raw_offset':offset,'storage':'static' if attrs&0x10 else 'instance',
            'type_index':typeidx,'il2cpp_type_code':hex(kind),'primitive_type_candidate':PRIMITIVES.get(kind) if not bits&(1<<30) else None,
            'by_reference':bool(bits&(1<<30)),
            'type_bits':hex(bits),'type_data':hex(data_ptr),'type_record_rva':hex(type_ptr-image.base)})
    value={'type_index':type_index,'type_name':klass['name'],'fields':result,'metadata_observation_id':row['id'],
           'registration_rva':hex(va-image.base),'field_offsets_table_rva':hex(field_array-image.base) if field_array else None,
           'binary_sha256':digest,'address_space':'pe_rva','metadata_snapshot_id':metadata_snapshot,
           'status':'candidate','notice':'Registration and type interpretation are static heuristics; offsets and types are not independently validated runtime facts.'}
    writer=SQLiteEvidenceWriter(db)
    sid=writer.snapshot(Snapshot('pe-field-layout-candidate',binary,options={'binary_sha256':digest,'address_space':'pe_rva',
        'metadata_snapshot_id':metadata_snapshot,'type_index':type_index,'registration_rva':hex(va-image.base),'rule_version':1},
        input_sha256=digest,limitations=[value['notice'],'Static fields may use a separate storage base; no generic instantiation or value-type adjustment is inferred.']))
    if writer.has_snapshot_data(sid): return {'snapshot_id':sid,'status':'already_imported','fields':result}
    writer.observation(Observation(sid,type_id,'pe_field_layout_candidate',value,'type_index:'+str(type_index)))
    return {'snapshot_id':sid,'status':'imported','fields':result}
