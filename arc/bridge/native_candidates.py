"""Import attributed method/address candidates and inspect ELF entry bytes."""
import hashlib
import json
from collections import Counter
from pathlib import Path

import capstone
from ..core import Entity, Observation, Relation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter
from ..store import digest
from .il2cpp_scan import Image


def import_native_candidates(connection, path, metadata_snapshot, metadata, binary, provenance=''):
    row = connection.execute("SELECT source,options FROM snapshots WHERE id=?", (metadata_snapshot,)).fetchone()
    if row is None or row['source'] != 'r2unity-classes': raise ValueError('expected r2unity metadata snapshot')
    options = json.loads(row['options']); metadata_sha = digest(metadata)
    binary_bytes = Path(binary).read_bytes(); binary_sha = hashlib.sha256(binary_bytes).hexdigest()
    if metadata_sha != options.get('metadata_sha256') or binary_sha != options.get('binary_sha256'):
        raise ValueError('binary or metadata hash differs from metadata snapshot')
    image = Image(binary_bytes)
    raw = Path(path).read_bytes(); mapping = json.loads(raw)
    if not isinstance(mapping, dict) or not mapping: raise ValueError('expected nonempty address map')
    methods = {}
    for item in connection.execute("SELECT entity_id,data FROM observations WHERE snapshot_id=? AND kind='r2unity_class'", (metadata_snapshot,)):
        klass = json.loads(item['data'])
        for method in klass.get('methods', []):
            idx = method.get('index')
            if type(idx) is not int or idx in methods: raise ValueError('missing or duplicate metadata method index')
            methods[idx] = (item['entity_id'], klass['name'], method)
    accepted = []; rejected = Counter(); addresses = {}
    for text, entries in mapping.items():
        try:
            address = int(text, 0)
            va = address + image.base
            width = 4 if image.kind == 'elf' else 1
            if address < 0 or (image.kind == 'elf' and address % 4): raise ValueError()
            byte_offset = image.offset(va,width,executable=True)
        except (ValueError, TypeError):
            rejected['invalid_or_nonexecutable_address'] += len(entries) if isinstance(entries,list) else 1
            continue
        if not isinstance(entries,list): rejected['malformed_entry_list'] += 1; continue
        available = 4 if image.kind == 'elf' else 15
        while available > width:
            try: image.offset(va,available,executable=True); break
            except ValueError: available -= 1
        addresses[address] = binary_bytes[byte_offset:byte_offset+available]
        for entry in entries:
            if not isinstance(entry,dict) or type(entry.get('method_index')) is not int or not isinstance(entry.get('name'),str):
                rejected['malformed_candidate'] += 1; continue
            method = methods.get(entry['method_index'])
            if method is None: rejected['unknown_method_index'] += 1; continue
            expected = method[1]+'::'+method[2]['name']
            if entry['name'] != expected: rejected['metadata_name_mismatch'] += 1; continue
            accepted.append((address,entry,method))
    settings = {'metadata_snapshot_id':metadata_snapshot,'metadata_sha256':metadata_sha,'binary_sha256':binary_sha,
                'address_space':image.address_space,'image_base':hex(image.base),'binary_format':image.kind,
                'input_attribution':'user_declared_unverified',
                'provenance':provenance,'validator_version':2,'capstone_version':capstone.__version__}
    writer=SQLiteEvidenceWriter(connection)
    sid=writer.snapshot(Snapshot('native-address-candidates',path,options=settings,
        input_sha256=hashlib.sha256(raw).hexdigest(),limitations=[
            'The candidate map is externally produced; its attribution to these inputs is user declared, not independently established.',
            'Matching metadata index/name and executable bytes do not prove method identity or boundary.',
            'Shared addresses, generic implementations and unsupported relocations may affect mapping.']))
    report={'snapshot_id':sid,'binary_sha256':binary_sha,'metadata_sha256':metadata_sha,
            'accepted_candidates':len(accepted),'accepted_methods':len({e['method_index'] for _,e,_ in accepted}),
            'accepted_addresses':len({a for a,_,_ in accepted}),'rejected':dict(rejected),
            'map_attribution':'user_declared_unverified','address_check':'file_backed_executable_'+image.address_space}
    if writer.has_snapshot_data(sid): report['status']='already_imported'; return report
    writer.observation(Observation(sid,None,'native_candidate_summary',report))
    decoder=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM) if image.kind=='elf' else capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    seen_methods=set(); seen_addresses=set()
    for address,entry,(type_id,type_name,method) in accepted:
        idx=entry['method_index']; method_id='r2unity-method:'+metadata_sha+':'+str(idx)
        native_id='native-address:'+binary_sha+':'+image.address_space+':'+hex(address)
        if idx not in seen_methods:
            writer.entity(Entity(method_id,type_name+'.'+method['name'],'metadata_method',
                                 {'metadata_sha256':metadata_sha,'method_index':idx}))
            writer.observation(Observation(sid,method_id,'metadata_method_candidate',
                {'metadata_snapshot_id':metadata_snapshot,'declaring_type_id':type_id,'method':method},'method_index:'+str(idx)))
            writer.relation(Relation(sid,type_id,method_id,'declares_method',{'metadata_snapshot_id':metadata_snapshot},'method_index:'+str(idx)))
            seen_methods.add(idx)
        if address not in seen_addresses:
            writer.entity(Entity(native_id,hex(address),'binary_address',
                                 {'binary_sha256':binary_sha,'address_space':image.address_space,'address':hex(address)}))
            instruction=next(decoder.disasm(addresses[address],address,count=1),None)
            data={'binary_sha256':binary_sha,'address_space':image.address_space,'address':hex(address),
                  'bytes':bytes(instruction.bytes).hex() if instruction else addresses[address][:1].hex(),'mnemonic':instruction.mnemonic if instruction else None,
                  'operands':instruction.op_str if instruction else None,'decode_status':'decoded' if instruction else 'undecoded',
                  'scope':'single_instruction_not_function_boundary'}
            writer.observation(Observation(sid,native_id,'native_entry_instruction',data,hex(address)))
            seen_addresses.add(address)
        writer.relation(Relation(sid,method_id,native_id,'candidate_native_address',
            {'method_index':idx,'source_name':entry['name'],'identity_status':'unverified',
             'metadata_snapshot_id':metadata_snapshot,'binary_sha256':binary_sha},hex(address)))
    report['status']='imported'
    return report
