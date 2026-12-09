"""Compare a Ghidra export with binary bytes and independent Capstone decoding."""
import argparse
import json
from collections import Counter
from pathlib import Path
import capstone
from .bridge.il2cpp_scan import Image, sha


def compare(export, binary, address_offset, candidate_map=None, provenance='unspecified'):
    image=Image(binary)
    if image.kind!='elf': raise ValueError('this Ghidra comparison currently supports AArch64 ELF only')
    program=export.get('program',{})
    if program.get('executable_sha256','').lower()!=sha(binary): raise ValueError('Ghidra binary SHA-256 mismatch')
    functions=export.get('functions')
    if not isinstance(functions,list): raise ValueError('invalid Ghidra function list')
    decoder=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM); totals=Counter(); details=[]
    for function in functions:
        ghidra_addr=int(function['address'],16); entry=ghidra_addr-address_offset
        if entry<0: raise ValueError('negative normalized address')
        status=Counter(); diffs=[]
        for item in function.get('instructions',[]):
            address=int(item['address'],16)-address_offset
            data=bytes.fromhex(item['bytes'])
            if not data: raise ValueError('empty instruction')
            try: off=image.offset(address,len(data),executable=True); actual=binary[off:off+len(data)]
            except ValueError:
                status['not_executable_file_backed']+=1; continue
            if actual!=data: status['byte_mismatch']+=1;continue
            status['bytes_match']+=1
            ins=next(decoder.disasm(actual,address,count=1),None)
            if ins is None or ins.size!=len(data): status['capstone_decode_mismatch']+=1;continue
            ghidra_mnemonic=item.get('text','').split(maxsplit=1)[0].lower() if item.get('text','').strip() else ''
            if ghidra_mnemonic==ins.mnemonic.lower(): status['mnemonic_match']+=1
            else:
                status['mnemonic_difference']+=1
                if len(diffs)<10: diffs.append({'address':hex(address),'ghidra':ghidra_mnemonic,'capstone':ins.mnemonic})
        totals.update(status)
        candidates=(candidate_map or {}).get(hex(entry),[])
        details.append({'entry_elf_va':hex(entry),'ghidra_name':function.get('name'),
            'instruction_counts':dict(status),'mnemonic_examples':diffs,
            'entry_candidates':candidates})
    return {'schema':'arc.ghidra-capstone-comparison.v1','binary_sha256':sha(binary),
        'ghidra_version':export.get('version'),'address_offset':address_offset,'function_count':len(details),
        'counts':dict(totals),'functions':details,'export_provenance':provenance,
        'notice':'Comparison of selected instructions only. Matching bytes or mnemonics does not verify identities, function boundaries or behavior; provenance may include manually seeded functions.'}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('export');p.add_argument('binary')
    p.add_argument('--address-offset',required=True,type=lambda x:int(x,0));p.add_argument('--candidate-map')
    p.add_argument('--provenance',default='unspecified');p.add_argument('--output',required=True)
    a=p.parse_args();raw=Path(a.export).read_bytes();binary=Path(a.binary).read_bytes()
    map_raw=Path(a.candidate_map).read_bytes() if a.candidate_map else None
    result=compare(json.loads(raw),binary,a.address_offset,json.loads(map_raw) if map_raw else None,a.provenance)
    result['ghidra_export_sha256']=sha(raw);result['candidate_map_sha256']=sha(map_raw) if map_raw else None
    with Path(a.output).open('x',encoding='utf-8') as out: json.dump(result,out,ensure_ascii=False,indent=2)
    print(json.dumps({k:v for k,v in result.items() if k!='functions'}))


if __name__=='__main__': main()
