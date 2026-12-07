"""Import independent observations; links by address remain explicitly candidates."""
import json
import struct
from pathlib import Path
from .store import snapshot, entity, observation, relation, already, digest
from .analysis import instruction_cfg

def read(path): return json.loads(Path(path).read_text(encoding='utf-8-sig'))

def metadata(c, path):
    data=read(path); record=data['records'][0]; result=record['normalized_result']
    artifact_sha=(result.get('artifact') or {}).get('sha256')
    for old in c.execute("SELECT input_sha256, options FROM snapshots WHERE source='metadata'"):
        old_sha=(json.loads(old['options']).get('artifact') or {}).get('sha256')
        if artifact_sha and old_sha:
            if artifact_sha.lower()!=old_sha.lower(): raise ValueError('workspace contains different metadata artifact')
        elif old['input_sha256'] != digest(path):
            raise ValueError('metadata artifact identity unknown; only the exact same bundle can be reimported')
    sid=snapshot(c,'metadata',path,version=str(data.get('evidence_format','')),options={'providers':data.get('providers',[]),'artifact':result.get('artifact'),'metadata_version':result.get('metadata_version')},limitations=record.get('limitations',[]))
    if already(c,sid): return sid
    types=result['types']
    for i,m in enumerate(result['methods']):
        idx=m['declaring_type']; chain=[]; seen=set(); namespace=''
        while 0 <= idx < len(types) and idx not in seen:
            seen.add(idx); t=types[idx]; chain.append(t.get('name','')); namespace=t.get('namespace') or namespace; idx=t.get('declaring_type',-1)
        name='.'.join(filter(None,[namespace]+list(reversed(chain))+[m.get('name')]))
        eid='metadata:method:'+str(i); entity(c,eid,name,metadata={'method_index':i})
        observation(c,sid,eid,'metadata',m,location='method_index:'+str(i))
    return sid

def candidates(c,path):
    data=read(path); sid=snapshot(c,'address-candidates',path,limitations=['Address associations are candidates; shared addresses and cross-build mismatches are possible.'])
    if already(c,sid): return sid
    for addr, methods in data.items():
        aid='native:'+hex(int(addr,0)); entity(c,aid,hex(int(addr,0)),'native_address',{'address':hex(int(addr,0))})
        for m in methods:
            mid='metadata:method:'+str(m['method_index'])
            if c.execute('SELECT 1 FROM entities WHERE id=?',(mid,)).fetchone(): relation(c,sid,mid,aid,'candidate_address',m,addr)
    return sid

def check_binary(c, sha):
    if not sha or sha.lower() in ('unknown','none'): return
    for row in c.execute("SELECT source,input_sha256,options FROM snapshots WHERE source IN ('ghidra','capstone')"):
        other = row['input_sha256'] if row['source']=='capstone' else json.loads(row['options']).get('executable_sha256')
        if other and other.lower() not in ('unknown','none') and other.lower()!=sha.lower():
            raise ValueError('workspace already contains observations from a different native binary')

def ghidra_id(address,offset=0,scope=''):
    try: value=int(address,16)
    except ValueError: return 'ghidra:address:'+scope+':'+address
    value -= offset
    if value < 0: raise ValueError('address offset produces a negative address')
    return 'native:'+hex(value)

class ElfImage:
    def __init__(self,path):
        self.path=path
        with open(path,'rb') as f:
            header=f.read(64)
            if header[:6] != b'\x7fELF\x02\x01': raise ValueError('expected little-endian ELF64')
            self.machine=struct.unpack_from('<H',header,18)[0]
            phoff=struct.unpack_from('<Q',header,32)[0]; entsize,num=struct.unpack_from('<HH',header,54)
            self.segments=[]
            for i in range(num):
                f.seek(phoff+i*entsize); ph=f.read(entsize)
                typ,flags,off,va,pa,filesz,memsz,align=struct.unpack_from('<IIQQQQQQ',ph)
                if typ==1: self.segments.append((va,filesz,off))
    def read(self,address,size):
        for va,filesz,off in self.segments:
            if va<=address and address+size<=va+filesz:
                with open(self.path,'rb') as f:
                    f.seek(off+address-va); result=f.read(size)
                if len(result)==size: return result
        raise ValueError('range is not fully backed by an ELF load segment')

def ghidra(c,path,address_offset=0,binary=None):
    if binary is None: raise ValueError('Ghidra import requires --binary for identity and byte verification')
    data=read(path); binary_sha=digest(binary); reported=data.get('program',{}).get('executable_sha256')
    if not reported or reported.lower()!=binary_sha.lower(): raise ValueError('Ghidra executable SHA-256 does not match binary')
    check_binary(c,binary_sha); image=ElfImage(binary); checks=[]
    for f in data['functions']:
        ghidra_id(f['address'],address_offset)
        checked=0
        for ins in f.get('instructions',[]):
            address=int(ins['address'],16)-address_offset
            if address<0: raise ValueError('address offset produces a negative address')
            try: expected=bytes.fromhex(ins['bytes'])
            except (KeyError,ValueError) as e: raise ValueError('missing or invalid Ghidra instruction bytes') from e
            if not expected: raise ValueError('empty Ghidra instruction bytes')
            if image.read(address,len(expected))!=expected: raise ValueError('Ghidra byte mismatch at '+hex(address)+'; check address offset and binary')
            checked+=1
        if checked and not any(ins.get('address')==f['address'] for ins in f.get('instructions',[])):
            raise ValueError('Ghidra function entry is not among its verified instructions')
        checks.append({'binary_identity':'matched_sha256','address_mapping_status':'byte_verified' if checked else 'unverified', 'byte_match_status':'matched' if checked else 'not_checked','instructions_checked':checked,'range_boundary_status':'unverified'})
    sid=snapshot(c,'ghidra',path,version=data.get('version','unknown'),options={'program':data.get('program',{}),'address_offset':address_offset,'binary_path':str(Path(binary).resolve()),'executable_sha256':binary_sha,'verification':'all_exported_instruction_bytes','extractor_version':3},limitations=data.get('limitations',[]))
    if already(c,sid): return sid
    for f,check in zip(data['functions'],checks):
        if not check['instructions_checked']:
            observation(c,sid,None,'ghidra_unverified',{'function':f,'verification':check},f.get('address'))
            continue
        eid=ghidra_id(f['address'],address_offset,sid); entity(c,eid,f.get('name',eid),'native_address',{'address':f['address']})
        f=dict(f); f['verification']=check
        high=f.pop('high_pcode',None)
        observation(c,sid,eid,'ghidra',f,f['address'])
        if isinstance(high,dict):
            # The decompiler can follow control flow beyond the exported function body.
            # Only the explicitly exported instructions were checked against the ELF.
            verified_addresses={int(ins['address'],16) for ins in f.get('instructions',[])}
            for op in high.get('operations',[]):
                try: op['anchor_in_verified_instructions']=int(op['address'],16) in verified_addresses
                except (KeyError,TypeError,ValueError): op['anchor_in_verified_instructions']=False
            high['verification']={**check,'scope':'exported_instruction_bytes_only',
                                  'pcode_semantics':'not_independently_verified'}
            high['verified_instruction_count']=len(verified_addresses)
            high['outside_verified_instructions']=sum(not op['anchor_in_verified_instructions'] for op in high.get('operations',[]))
            observation(c,sid,eid,'ghidra_high_pcode',high,f['address'])
        hypotheses={(_address_key(h['reference'].get('from')), _address_key(h['reference'].get('to'))):h for h in instruction_cfg(f)['tail_call_hypotheses']}
        for ref in f.get('references',[]):
            target=ref.get('target_function') or ref.get('to')
            if not target: continue
            dst=ghidra_id(target,address_offset,sid+':'+eid); entity(c,dst,ref.get('target_name') or dst,'native_address',{'address':target})
            relation(c,sid,eid,dst,'call' if ref.get('is_call') else 'xref',ref,ref.get('from'))
            hypothesis=hypotheses.get((_address_key(ref.get('from')), _address_key(ref.get('to'))))
            if hypothesis and dst!=eid and dst.startswith('native:'):
                relation(c,sid,eid,dst,'tail_call_hypothesis',hypothesis,ref.get('from'))
    for sym in data.get('symbols',[]): observation(c,sid,None,'symbol',sym,sym.get('address'))
    return sid

def _address_key(value):
    try: return int(value,16)
    except (TypeError,ValueError): return None


def capstone_operand(ins,o):
    import capstone
    result={'type':o.type,'register':ins.reg_name(o.reg) if o.type==capstone.arm64_const.ARM64_OP_REG else None,'immediate':o.imm if o.type==capstone.arm64_const.ARM64_OP_IMM else None,
            'shift':{'type':o.shift.type,'value':o.shift.value},'extension':o.ext,'access':o.access}
    if o.type==capstone.arm64_const.ARM64_OP_MEM:
        result['memory']={'base':ins.reg_name(o.mem.base) if o.mem.base else None,'index':ins.reg_name(o.mem.index) if o.mem.index else None,'displacement':o.mem.disp}
    if o.type==capstone.arm64_const.ARM64_OP_FP:
        result['floating_point']={'value':o.fp,'source':'capstone_operand_fp','width_bits':None,'encoded_bits':None}
    return result

def capstone(c,binary,address,size,range_source=None):
    import capstone
    address=int(address,0) if isinstance(address,str) else address
    if size<1 or size>65536: raise ValueError('size must be 1..65536')
    if address % 4 or size % 4: raise ValueError('AArch64 address and size must be 4-byte aligned')
    image=ElfImage(binary)
    if image.machine!=183: raise ValueError('expected AArch64 ELF')
    code=image.read(address,size)
    check_binary(c,digest(binary))
    opts={'address':hex(address),'size':size,'architecture':'aarch64','detail':True,'extractor_version':3,'range_source':str(Path(range_source).resolve()) if range_source else None,'range_source_sha256':digest(range_source) if range_source else None}
    sid=snapshot(c,'capstone',binary,version=capstone.__version__,options=opts,limitations=['Explicit range is not proof of a function boundary.','Disassembly and operands do not establish runtime behavior.'])
    if already(c,sid): return sid
    cs=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM); cs.detail=True
    instructions=[]
    for ins in cs.disasm(code,address):
        instructions.append({'address':hex(ins.address),'bytes':ins.bytes.hex(),'size':ins.size,'mnemonic':ins.mnemonic,'op_str':ins.op_str,'groups':[ins.group_name(x) for x in ins.groups], 'registers_read':[ins.reg_name(x) for x in ins.regs_access()[0]],'registers_written':[ins.reg_name(x) for x in ins.regs_access()[1]],'condition':ins.cc,'writeback':ins.writeback,'operands':[capstone_operand(ins,o) for o in ins.operands]})
    eid='native:'+hex(address); entity(c,eid,hex(address),'native_address',{'address':hex(address)})
    observation(c,sid,eid,'disassembly',{'instructions':instructions,'requested_bytes':size,'decoded_bytes':sum(x['size'] for x in instructions),'decode_complete':sum(x['size'] for x in instructions)==size,'undecoded_ranges':([] if sum(x['size'] for x in instructions)==size else [{'start':hex(address+sum(x['size'] for x in instructions)),'size':size-sum(x['size'] for x in instructions)}]),'binary_identity':'sha256_recorded','address_mapping_status':'elf_program_headers','byte_match_status':'read_from_binary','range_boundary_status':'unverified'},hex(address))
    return sid

def ilspy(c,path,entity_id,version,assembly,role='unknown'):
    if not c.execute('SELECT 1 FROM entities WHERE id=?',(entity_id,)).fetchone(): raise ValueError('unknown entity')
    sid=snapshot(c,'ilspy',path,version=version,options={'entity_id':entity_id,'assembly_path':str(Path(assembly).resolve()),'assembly_sha256':digest(assembly),'artifact_role':role,'derived_from':{'assembly_sha256':digest(assembly)},'attribution_status':'unverified'},limitations=['Imported output must be attributed to its managed assembly; candidate code is not independent evidence of original native behavior.'])
    if not already(c,sid): observation(c,sid,entity_id,'ilspy_text',Path(path).read_text(encoding='utf-8-sig'))
    return sid


def dossier(c,path):
    data=read(path)
    if not isinstance(data.get('slices'),list) or not isinstance(data.get('fields'),list): raise ValueError('expected native dossier with slices and fields')
    sid=snapshot(c,'native-dossier',path,options={'declared_binary':data.get('binary'),'declared_type':data.get('type'),'extractor_version':2}, limitations=[data.get('scope','Dossier provenance and semantic annotations require independent verification.'),'Dossier binary and method associations are unverified.'])
    if already(c,sid): return sid
    for item in data['slices']:
        if not item.get('start'): continue
        eid='native:'+hex(int(item['start'],0)); entity(c,eid,eid,'native_address',{'address':item['start']})
        observation(c,sid,eid,'native_dossier',{'declared_type':data.get('type'),'fields':data['fields'],'usages':data.get('usages',{}),'constants':data.get('constants',{}),'slice':item,'scope':data.get('scope'),'identity_status':'unverified','range_boundary_status':'unverified'},item['start'])
    return sid
