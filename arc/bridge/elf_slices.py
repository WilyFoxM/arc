"""Import bounded ARM64 executable slices from adjacent candidate entries."""
import hashlib
import json
import shutil
from collections import Counter, defaultdict
from pathlib import Path
import capstone
from .il2cpp_scan import Image
from ..core import Observation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter


def import_elf_slices(db,native_snapshot,binary,max_bytes=4096,batch_size=100):
    if type(max_bytes) is not int or not 4<=max_bytes<=65536 or max_bytes%4 or not 1<=batch_size<=1000:
        raise ValueError('invalid size or batch size')
    row=db.execute("select options from snapshots where id=? and source='native-address-candidates'",(native_snapshot,)).fetchone()
    if row is None: raise ValueError('unknown native candidate snapshot')
    opts=json.loads(row['options']); raw=Path(binary).read_bytes(); sha=hashlib.sha256(raw).hexdigest()
    if opts.get('binary_sha256')!=sha or opts.get('address_space')!='elf_va': raise ValueError('binary hash or address space mismatch')
    image=Image(raw)
    if image.kind!='elf': raise ValueError('AArch64 ELF required')
    grouped=defaultdict(list)
    for r in db.execute("select source_id,target_id,location,data from relations where snapshot_id=? and kind='candidate_native_address'",(native_snapshot,)):
        data=json.loads(r['data']); grouped[(int(r['location'],0),r['target_id'])].append(data['method_index'])
    if not grouped: raise ValueError('candidate snapshot contains no addresses')
    entries=sorted(grouped); addresses=[x[0] for x in entries]
    if len(set(addresses))!=len(addresses): raise ValueError('conflicting address entities')
    options={'native_snapshot_id':native_snapshot,'binary_sha256':sha,'address_space':'elf_va',
             'max_bytes':max_bytes,'capstone_version':capstone.__version__,'rule_version':1}
    notice='A slice ends at the next indexed candidate entry or a byte/segment limit; neither method identity nor function boundaries are proven. Data and padding can decode as instructions.'
    writer=SQLiteEvidenceWriter(db)
    sid=writer.snapshot(Snapshot('elf-native-slices',binary,version=capstone.__version__,options=options,input_sha256=sha,
        limitations=[notice,'Undecoded bytes are retained; control flow, runtime behavior and lifted semantics are not established.']))
    db.commit()
    workspace_path=next((x[2] for x in db.execute('pragma database_list') if x[1]=='main' and x[2]),None)
    existing={r[0] for r in db.execute("select entity_id from observations where snapshot_id=? and kind='native_body'",(sid,))}
    decoder=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM); totals=Counter(); errors=[]
    for i,(address,entity) in enumerate(entries):
        if entity in existing: totals['already_imported']+=1; continue
        segments=[(lo,hi) for lo,hi,_,ex in image.loads if ex and lo<=address<hi]
        if len(segments)!=1 or address%4:
            errors.append({'address':hex(address),'reason':'ambiguous_segment_or_alignment'}); continue
        _,end=segments[0]; next_address=addresses[i+1] if i+1<len(addresses) and addresses[i+1]<end else None
        stop=min(end,address+max_bytes,next_address if next_address is not None else end)
        size=(stop-address)//4*4
        if size<4:
            errors.append({'address':hex(address),'reason':'insufficient_file_backed_bytes'}); continue
        off=image.offset(address,size,executable=True); code=raw[off:off+size]; instructions=[]
        for ins in decoder.disasm(code,address):
            instructions.append({'address':hex(ins.address),'bytes':bytes(ins.bytes).hex(),'size':ins.size,'mnemonic':ins.mnemonic,'operands':ins.op_str})
        decoded=sum(x['size'] for x in instructions)
        source='next_candidate_entry' if next_address is not None and stop==next_address else 'byte_limit' if stop==address+max_bytes else 'segment_end'
        methods=sorted(grouped[(address,entity)])
        value={'binary_sha256':sha,'address_space':'elf_va','start':hex(address),'architecture':'aarch64','abi':'aapcs64_candidate',
               'native_snapshot_id':native_snapshot,'method_index':methods[0] if len(methods)==1 else None,'method_indices':methods,
               'boundary':{'source':source,'end_exclusive':hex(address+size),'next_candidate_address':hex(next_address) if next_address is not None else None,
                           'verified':False,'range_truncated':source!='next_candidate_entry'},
               'raw_bytes':code.hex(),'instructions':instructions,'decoded_bytes':decoded,'requested_bytes':size,
               'stop_reason':'undecoded_bytes' if decoded!=size else 'candidate_slice_end','identity_status':'unverified','notice':notice}
        writer.observation(Observation(sid,entity,'native_body',value,hex(address)))
        totals['imported']+=1; totals['instructions']+=len(instructions); totals['bytes']+=size
        totals['undecoded_slices']+=decoded!=size; totals['capped_slices']+=source=='byte_limit'
        if totals['imported']%batch_size==0:
            db.commit()
            if workspace_path and shutil.disk_usage(workspace_path).free<4*1024**3: raise ValueError('less than 4 GiB free; earlier batches preserved')
            if totals['imported']%5000==0: print(json.dumps({'snapshot_id':sid,'progress':dict(totals)},ensure_ascii=False),flush=True)
    db.commit()
    return {'snapshot_id':sid,'total_addresses':len(entries),'counts':dict(totals),'errors':errors,'notice':notice}
