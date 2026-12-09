"""Compare independent Ghidra function entries with static IL2CPP candidates."""
import argparse
import json
from collections import Counter
from pathlib import Path
from .bridge.il2cpp_scan import Image, sha


def compare(export, binary, scan_report, candidate_map, analysis_status, include_pe_unwind=False):
    image=Image(binary); program=export.get('program',{})
    if program.get('executable_sha256','').lower()!=sha(binary): raise ValueError('Ghidra binary hash mismatch')
    if scan_report.get('binary_sha256')!=sha(binary): raise ValueError('scan report binary hash mismatch')
    if scan_report.get('address_space')!=image.address_space: raise ValueError('address space mismatch')
    try: base=int(program['image_base'],16)
    except (KeyError,ValueError,TypeError) as exc: raise ValueError('invalid Ghidra image base') from exc
    native_base=min(x[0] for x in image.loads) if image.kind=='elf' else 0
    entries={}; malformed=0
    for fn in export.get('functions',[]):
        try:
            address=int(fn['entry'],16)-base+native_base
            if address<0: raise ValueError()
            image.offset(address+image.base if image.kind=='pe' else address,1,executable=True)
        except (KeyError,TypeError,ValueError): malformed+=1; continue
        entries.setdefault(hex(address),[]).append(fn)
    counts=Counter(); samples={'matched_unique':[],'matched_shared':[],'missing_ghidra_entry':[]}
    for address,methods in candidate_map.items():
        ghidra=entries.get(address,[])
        if ghidra:
            category='matched_shared' if len(methods)>1 else 'matched_unique'
            counts['candidate_addresses_matching_ghidra_entry']+=1
            counts['candidate_methods_matching_ghidra_entry']+=len(methods)
            if any(f.get('entry_instruction_present') is True for f in ghidra):
                counts['matching_candidates_with_decoded_entry']+=1
            elif any(f.get('entry_instruction_present') is False for f in ghidra):
                counts['matching_candidates_without_decoded_entry']+=1
            else:
                counts['matching_candidates_decode_status_unknown']+=1
        else:
            category='missing_ghidra_entry';counts['candidate_addresses_without_ghidra_entry']+=1
            counts['candidate_methods_without_ghidra_entry']+=len(methods)
        if len(samples[category])<10:
            samples[category].append({'address':address,'candidate_count':len(methods),
                'method_examples':methods[:3], 'ghidra_functions':ghidra[:3]})
    result={'schema':'arc.ghidra-function-comparison.v1','binary_sha256':sha(binary),
        'address_space':image.address_space,'ghidra_image_base':hex(base),
        'ghidra_version':export.get('version'),'ghidra_language':program.get('language'),
        'analysis_status':analysis_status,'ghidra_exported_function_count':len(export.get('functions',[])),
        'ghidra_file_backed_entries':len(entries),'ghidra_nonfile_or_invalid_entries':malformed,
        'candidate_addresses':len(candidate_map),'counts':dict(counts),'samples':samples,
        'notice':'Exact entry overlap compares two static analyses. It does not prove method identity or boundaries. A missing Ghidra entry is not proof of an invalid candidate; analysis may be incomplete.'}
    if include_pe_unwind:
        if image.kind!='pe': raise ValueError('PE unwind comparison requires PE input')
        from .bridge.pe_body import _runtime_ranges
        unwind={hex(start) for start,_,_ in _runtime_ranges(binary,image)}
        candidates=set(candidate_map); ghidra=set(entries)&candidates; unwind &= candidates
        result['pe_unwind_overlap']={'candidate_ghidra_entries':len(ghidra),
            'candidate_unwind_entries':len(unwind),'intersection':len(ghidra&unwind),
            'only_ghidra':len(ghidra-unwind),'only_unwind':len(unwind-ghidra),
            'notice':'Equal sets do not establish causal dependence; PE unwind may be an input to Ghidra analysis.'}
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('export');p.add_argument('binary');p.add_argument('scan_report');p.add_argument('candidate_map')
    p.add_argument('--analysis-status',required=True);p.add_argument('--pe-unwind',action='store_true');p.add_argument('--output',required=True);a=p.parse_args()
    raw=Path(a.export).read_bytes();binary=Path(a.binary).read_bytes();report_raw=Path(a.scan_report).read_bytes();map_raw=Path(a.candidate_map).read_bytes()
    report=json.loads(report_raw)
    if report.get('map_sha256')!=sha(map_raw): raise ValueError('candidate map hash mismatch')
    result=compare(json.loads(raw),binary,report,json.loads(map_raw),a.analysis_status,a.pe_unwind)
    result.update(ghidra_export_sha256=sha(raw),scan_report_sha256=sha(report_raw),candidate_map_sha256=sha(map_raw))
    with Path(a.output).open('x',encoding='utf-8') as f: json.dump(result,f,ensure_ascii=False,indent=2)
    print(json.dumps({k:v for k,v in result.items() if k!='samples'}))


if __name__=='__main__': main()
