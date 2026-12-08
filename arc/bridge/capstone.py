"""Capstone ARC Bridge: import AArch64 disassembly snapshots."""
from pathlib import Path
from ..store import digest
from ..core import Entity, Observation, Snapshot
from ..core import EvidenceWriter
from .common import check_binary, ElfImage

def capstone_operand(ins,o):
    import capstone
    result={'type':o.type,'register':ins.reg_name(o.reg) if o.type==capstone.arm64_const.ARM64_OP_REG else None,'immediate':o.imm if o.type==capstone.arm64_const.ARM64_OP_IMM else None,
            'shift':{'type':o.shift.type,'value':o.shift.value},'extension':o.ext,'access':o.access}
    if o.type==capstone.arm64_const.ARM64_OP_MEM:
        result['memory']={'base':ins.reg_name(o.mem.base) if o.mem.base else None,'index':ins.reg_name(o.mem.index) if o.mem.index else None,'displacement':o.mem.disp}
    if o.type==capstone.arm64_const.ARM64_OP_FP:
        result['floating_point']={'value':o.fp,'source':'capstone_operand_fp','width_bits':None,'encoded_bits':None}
    return result

def capstone(writer: EvidenceWriter,binary,address,size,range_source=None):
    import capstone
    address=int(address,0) if isinstance(address,str) else address
    if size<1 or size>65536: raise ValueError('size must be 1..65536')
    if address % 4 or size % 4: raise ValueError('AArch64 address and size must be 4-byte aligned')
    image=ElfImage(binary)
    if image.machine!=183: raise ValueError('expected AArch64 ELF')
    code=image.read(address,size)
    check_binary(writer,digest(binary))
    opts={'address':hex(address),'size':size,'architecture':'aarch64','detail':True,'extractor_version':3,'range_source':str(Path(range_source).resolve()) if range_source else None,'range_source_sha256':digest(range_source) if range_source else None}
    sid=writer.snapshot(Snapshot('capstone',binary,version=capstone.__version__,options=opts,limitations=['Explicit range is not proof of a function boundary.','Disassembly and operands do not establish runtime behavior.']))
    if writer.has_snapshot_data(sid): return sid
    cs=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM); cs.detail=True
    instructions=[]
    for ins in cs.disasm(code,address):
        instructions.append({'address':hex(ins.address),'bytes':ins.bytes.hex(),'size':ins.size,'mnemonic':ins.mnemonic,'op_str':ins.op_str,'groups':[ins.group_name(x) for x in ins.groups], 'registers_read':[ins.reg_name(x) for x in ins.regs_access()[0]],'registers_written':[ins.reg_name(x) for x in ins.regs_access()[1]],'condition':ins.cc,'writeback':ins.writeback,'operands':[capstone_operand(ins,o) for o in ins.operands]})
    eid='native:'+hex(address); writer.entity(Entity(eid,eid,'native_address',{'address':hex(address),'address_space':'elf_va'}))
    writer.observation(Observation(sid,eid,'disassembly',{'instructions':instructions,'requested_bytes':size,'decoded_bytes':sum(x['size'] for x in instructions),'decode_complete':sum(x['size'] for x in instructions)==size,'undecoded_ranges':([] if sum(x['size'] for x in instructions)==size else [{'start':hex(address+sum(x['size'] for x in instructions)),'size':size-sum(x['size'] for x in instructions)}]),'binary_identity':'sha256_recorded','address_mapping_status':'elf_program_headers','byte_match_status':'read_from_binary','range_boundary_status':'unverified'},hex(address)))
    return sid
