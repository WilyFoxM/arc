"""Ghidra ARC Bridge: import verified Ghidra export snapshots."""
from pathlib import Path
from ..analysis import instruction_cfg
from ..store import digest
from ..core import Entity, Observation, Relation, Snapshot
from ..core import EvidenceWriter
from .common import read, check_binary, ElfImage

def ghidra_id(address,offset=0,scope=''):
    try: value=int(address,16)
    except ValueError: return 'ghidra:address:'+scope+':'+address
    value -= offset
    if value < 0: raise ValueError('address offset produces a negative address')
    return 'native:'+hex(value)

def ghidra(writer: EvidenceWriter,path,address_offset=0,binary=None):
    if binary is None: raise ValueError('Ghidra import requires --binary for identity and byte verification')
    data=read(path); binary_sha=digest(binary); reported=data.get('program',{}).get('executable_sha256')
    if not reported or reported.lower()!=binary_sha.lower(): raise ValueError('Ghidra executable SHA-256 does not match binary')
    check_binary(writer,binary_sha); image=ElfImage(binary); checks=[]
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
    sid=writer.snapshot(Snapshot('ghidra',path,version=data.get('version','unknown'),options={'program':data.get('program',{}),'address_offset':address_offset,'binary_path':str(Path(binary).resolve()),'executable_sha256':binary_sha,'verification':'all_exported_instruction_bytes','extractor_version':3},limitations=data.get('limitations',[])))
    if writer.has_snapshot_data(sid): return sid
    for f,check in zip(data['functions'],checks):
        if not check['instructions_checked']:
            writer.observation(Observation(sid,None,'ghidra_unverified',{'function':f,'verification':check},f.get('address')))
            continue
        eid=ghidra_id(f['address'],address_offset,sid); writer.entity(Entity(eid,eid,'native_address',{'address':eid[7:],'address_space':'elf_va'}))
        f=dict(f); f['verification']=check
        high=f.pop('high_pcode',None)
        writer.observation(Observation(sid,eid,'ghidra',f,f['address']))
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
            writer.observation(Observation(sid,eid,'ghidra_high_pcode',high,f['address']))
        hypotheses={(_address_key(h['reference'].get('from')), _address_key(h['reference'].get('to'))):h for h in instruction_cfg(f)['tail_call_hypotheses']}
        for ref in f.get('references',[]):
            target=ref.get('target_function') or ref.get('to')
            if not target: continue
            dst=ghidra_id(target,address_offset,sid+':'+eid); writer.entity(Entity(dst,dst,'native_address',{'address':dst[7:],'address_space':'elf_va'}) if dst.startswith('native:') else Entity(dst,ref.get('target_name') or dst,'source_address',{'address':target,'address_space':'ghidra'}))
            writer.relation(Relation(sid,eid,dst,'call' if ref.get('is_call') else 'xref',ref,ref.get('from')))
            hypothesis=hypotheses.get((_address_key(ref.get('from')), _address_key(ref.get('to'))))
            if hypothesis and dst!=eid and dst.startswith('native:'):
                writer.relation(Relation(sid,eid,dst,'tail_call_hypothesis',hypothesis,ref.get('from')))
    for sym in data.get('symbols',[]): writer.observation(Observation(sid,None,'symbol',sym,sym.get('address')))
    return sid

def _address_key(value):
    try: return int(value,16)
    except (TypeError,ValueError): return None
