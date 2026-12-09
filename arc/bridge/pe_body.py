"""Import PE x64 unwind ranges or explicitly limited entry previews."""
import hashlib
from pathlib import Path
import capstone
from .il2cpp_scan import Image, unpack
from ..core import Observation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter


def _runtime_ranges(raw,image):
    pe=unpack('<I',raw,60)[0]; opt=pe+24; optsize=unpack('<H',raw,pe+20)[0]
    if optsize<112: raise ValueError('invalid PE optional header')
    number=unpack('<I',raw,opt+108)[0]
    if number<=3: return []
    if optsize<112+4*8: raise ValueError('truncated PE data directories')
    rva,size=unpack('<II',raw,opt+112+3*8)
    if not rva and not size: return []
    if not rva or not size or size%12 or size>24_000_000: raise ValueError('invalid PE exception directory')
    off=image.offset(image.base+rva,size)
    return [unpack('<III',raw,p) for p in range(off,off+size,12)]


def import_pe_body(db, native_snapshot, method_index, binary, address=None, preview_bytes=64, max_bytes=65536):
    import json
    if type(method_index) is not int or method_index<0 or type(preview_bytes) is not int or not 1<=preview_bytes<=4096 or type(max_bytes) is not int or not 1<=max_bytes<=1048576:
        raise ValueError('invalid method index or byte limit')
    snap=db.execute("SELECT options FROM snapshots WHERE id=? AND source='native-address-candidates'",(native_snapshot,)).fetchone()
    if snap is None: raise ValueError('unknown native candidate snapshot')
    opts=json.loads(snap['options']); raw=Path(binary).read_bytes(); sha=hashlib.sha256(raw).hexdigest()
    if sha!=opts.get('binary_sha256'): raise ValueError('binary hash differs from native candidate snapshot')
    image=Image(raw)
    if image.kind!='pe' or opts.get('address_space')!='pe_rva': raise ValueError('expected PE x64 candidate snapshot')
    method_id='r2unity-method:'+opts['metadata_sha256']+':'+str(method_index)
    relations=list(db.execute("SELECT target_id,location FROM relations WHERE snapshot_id=? AND source_id=? AND kind='candidate_native_address' ORDER BY id",(native_snapshot,method_id)))
    if address is not None:
        selected=int(address,0) if isinstance(address,str) else address
        relations=[r for r in relations if int(r['location'],0)==selected]
    if len(relations)!=1: raise ValueError('select exactly one recorded native candidate address')
    rva=int(relations[0]['location'],0); exact=[r for r in _runtime_ranges(raw,image) if r[0]==rva]
    if len(exact)>1: raise ValueError('ambiguous PE runtime-function records')
    if exact:
        start,end,unwind=exact[0]
        if end<=start: raise ValueError('invalid runtime-function range')
        available=min(end-start,max_bytes); boundary={'source':'pe_exception_directory','start':hex(start),'end_exclusive':hex(end),'unwind_info_rva':hex(unwind),'range_truncated':available<end-start}
    else:
        available=preview_bytes; boundary={'source':'none','range_truncated':True,'notice':'bounded preview only; no function boundary established'}
        while available>1:
            try: image.offset(image.base+rva,available,executable=True);break
            except ValueError: available-=1
    offset=image.offset(image.base+rva,available,executable=True); code=raw[offset:offset+available]
    decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); instructions=[]; consumed=0; reason='range_end' if exact else 'preview_limit'
    for ins in decoder.disasm(code,rva):
        instructions.append({'address':hex(ins.address),'bytes':bytes(ins.bytes).hex(),'size':ins.size,'mnemonic':ins.mnemonic,'operands':ins.op_str})
        consumed+=ins.size
        if not exact and ins.mnemonic.startswith('ret'):
            reason='return_encountered_not_a_proven_boundary'; break
    if consumed<len(code) and reason not in ('return_encountered_not_a_proven_boundary',): reason='undecoded_bytes'
    data={'binary_sha256':sha,'address_space':'pe_rva','start':hex(rva),'architecture':'x86_64',
        'abi':'windows_x64_candidate','native_snapshot_id':native_snapshot,'method_index':method_index,
        'boundary':boundary,'instructions':instructions,'decoded_bytes':consumed,'requested_bytes':len(code),
        'stop_reason':reason,'identity_status':'unverified',
        'notice':'PE unwind ranges are native runtime-function records, not proof of managed-method identity or complete semantic behavior. A preview is not a function boundary.'}
    writer=SQLiteEvidenceWriter(db)
    settings={'binary_sha256':sha,'address_space':'pe_rva','native_snapshot_id':native_snapshot,'method_index':method_index,
              'address':hex(rva),'preview_bytes':preview_bytes,'max_bytes':max_bytes,'boundary':boundary,'capstone_version':capstone.__version__}
    sid=writer.snapshot(Snapshot('pe-native-body',binary,version=capstone.__version__,options=settings,input_sha256=sha,
        limitations=[data['notice'],'No control-flow reachability, runtime execution, field types or semantic equivalence are established.']))
    if writer.has_snapshot_data(sid): return {'snapshot_id':sid,'status':'already_imported','boundary':boundary}
    writer.observation(Observation(sid,relations[0]['target_id'],'native_body',data,hex(rva)))
    return {'snapshot_id':sid,'status':'imported','boundary':boundary,'instructions':len(instructions),'stop_reason':reason}
