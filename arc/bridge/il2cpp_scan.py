"""Discover IL2CPP module-pointer candidates without executing the target.

Supports metadata v31/v39 and little-endian AArch64 ELF64 or PE32+ x86-64.
Results are static candidates, not verified function identities or boundaries.
"""
import argparse
import hashlib
import json
import struct
from collections import Counter, defaultdict
from pathlib import Path


def sha(b): return hashlib.sha256(b).hexdigest()


def unpack(fmt, data, pos):
    size = struct.calcsize(fmt)
    if pos < 0 or pos + size > len(data): raise ValueError('truncated input')
    return struct.unpack_from(fmt, data, pos)


def metadata_index(raw, classes):
    magic, version = unpack('<II',raw,0)
    if magic != 0xfab11baf or version not in (31,39): raise ValueError('supported metadata versions are 31 and 39')
    step = 12 if version == 39 else 8
    def section(i):
        parts=unpack('<III' if step==12 else '<II',raw,8+i*step)
        off,size=parts[:2]
        if off+size>len(raw): raise ValueError('metadata section outside file')
        return parts
    strings=section(2); met=section(5); types=section(19); images=section(20)
    if classes.get('ok') is not True or not isinstance(classes.get('classes'),list) or classes.get('types') != len(classes['classes']):
        raise ValueError('expected complete r2unity class JSON')
    if classes.get('version') != version: raise ValueError('r2unity metadata version mismatch')
    def string(idx):
        if idx<0 or idx>=strings[1]: raise ValueError('invalid metadata string index')
        start=strings[0]+idx; end=raw.find(b'\0',start,strings[0]+strings[1])
        if end<0: raise ValueError('unterminated metadata string')
        return raw[start:end].decode('utf-8')
    type_count=classes['types']; methods_count=classes.get('methods')
    if type(methods_count) is not int or methods_count<=0 or met[1]%methods_count:
        raise ValueError('metadata method count mismatch')
    def width(count): return 1 if count<=0xff else 2 if count<=0xffff else 4
    type_width=width(type_count) if version==39 else 4
    if version==39:
        if types[2]!=type_count or met[2]!=methods_count: raise ValueError('metadata section counts mismatch')
        params=section(10); generic=section(14)
        if not params[2] or params[1]%params[2]: raise ValueError('unsupported compact parameter section')
        type_index_width=params[1]//params[2]-8
        param_width=width(params[2])
        generic_width=width(generic[2])
        if type_index_width not in (1,2,4): raise ValueError('unsupported compact type indices')
        token_offset=4+type_width+type_index_width+4+param_width+generic_width
    else: token_offset=24
    stride=met[1]//methods_count
    if stride != token_offset+12: raise ValueError('unsupported method record layout')
    image_stride=32+2*type_width
    if images[1]%image_stride: raise ValueError('unsupported image record layout')
    image_count=images[1]//image_stride
    if version==39 and image_count!=images[2]: raise ValueError('image count mismatch')
    index_fmt={1:'<B',2:'<H',4:'<I'}[type_width]
    modules=[]; owners={}
    for i in range(image_count):
        pos=images[0]+i*image_stride
        name=string(unpack('<I',raw,pos)[0]); first=unpack(index_fmt,raw,pos+8)[0]
        count=unpack('<I',raw,pos+8+type_width)[0]
        if first+count>type_count: raise ValueError('image type range outside metadata')
        module={'name':name,'types':count,'methods':[]}
        for idx in range(first,first+count):
            if idx in owners: raise ValueError('overlapping image type ranges')
            owners[idx]=module
        modules.append(module)
    seen=set(); seen_types=set()
    for cls in classes['classes']:
        idx=cls.get('index')
        if type(idx) is not int or idx not in owners or idx in seen_types or not isinstance(cls.get('methods'),list): raise ValueError('invalid type index')
        seen_types.add(idx)
        for method in cls['methods']:
            mi=method.get('index')
            if type(mi) is not int or mi<0 or mi>=methods_count or mi in seen: raise ValueError('invalid method index')
            seen.add(mi); pos=met[0]+mi*stride
            name=string(unpack('<I',raw,pos)[0]); declaring=unpack(index_fmt,raw,pos+4)[0]
            token=unpack('<I',raw,pos+token_offset)[0]
            if declaring!=idx or name!=method.get('name') or token!=int(method.get('token','0'),0):
                raise ValueError('r2unity output does not match raw metadata')
            owners[idx]['methods'].append({'index':mi,'name':cls['name']+'::'+name,'token':token})
    if len(seen)!=methods_count: raise ValueError('r2unity output lacks methods')
    return version,modules


class Image:
    def __init__(self,raw):
        self.raw=raw; self.loads=[]; self.relocs={}; self.unresolved=set(); self.other=Counter()
        if raw[:6]==b'\x7fELF\x02\x01': self._elf()
        elif raw[:2]==b'MZ': self._pe()
        else: raise ValueError('unsupported binary format')

    def _elf(self):
        b=self.raw
        if unpack('<H',b,18)[0]!=183: raise ValueError('only AArch64 ELF is supported')
        phoff,shoff=unpack('<QQ',b,32); phsize,phnum,shsize,shnum,_=unpack('<HHHHH',b,54)
        if phsize<56 or shsize<64 or not shnum: raise ValueError('ELF requires program and section headers')
        for i in range(phnum):
            kind,flags,off,va,_,size,_,_=unpack('<IIQQQQQQ',b,phoff+i*phsize)
            if kind==1:
                if off+size>len(b): raise ValueError('segment exceeds ELF file')
                self.loads.append((va,va+size,off,bool(flags&1)))
        for i in range(shnum):
            _,kind,_,_,off,size,_,_,_,entsize=unpack('<IIQQQQIIQQ',b,shoff+i*shsize)
            if kind in (9,19,0x60000001,0x60000002,0x6fffff00):
                raise ValueError('unsupported packed or REL relocation section')
            if kind!=4: continue
            if off+size>len(b) or (entsize or 24)!=24 or size%24: raise ValueError('invalid ELF relocation section')
            for p in range(off,off+size,24):
                addr,info,addend=unpack('<QQq',b,p); typ=info&0xffffffff
                if typ==1027:
                    if addr in self.relocs and self.relocs[addr]!=addend: self.unresolved.add(addr)
                    self.relocs[addr]=addend
                else: self.unresolved.add(addr); self.other[typ]+=1
        self.kind='elf';self.base=0;self.address_space='elf_va'

    def _pe(self):
        b=self.raw; pe=unpack('<I',b,60)[0]
        if b[pe:pe+4]!=b'PE\0\0': raise ValueError('invalid PE signature')
        machine,nsections=unpack('<HH',b,pe+4); optsize=unpack('<H',b,pe+20)[0]; opt=pe+24
        if machine!=0x8664 or unpack('<H',b,opt)[0]!=0x20b or optsize<112: raise ValueError('only PE32+ x86-64 is supported')
        self.base=unpack('<Q',b,opt+24)[0]
        for i in range(nsections):
            pos=opt+optsize+i*40
            va,sz,off=unpack('<III',b,pos+12); flags=unpack('<I',b,pos+36)[0]
            if off+sz>len(b): raise ValueError('section exceeds PE file')
            if sz: self.loads.append((self.base+va,self.base+va+sz,off,bool(flags&0x20000000)))
        self.kind='pe'; self.address_space='pe_rva'

    def offset(self,va,size=1,executable=None):
        found={off+va-start for start,end,off,ex in self.loads
               if start<=va and va+size<=end and (executable is None or ex==executable)}
        if len(found)!=1: raise ValueError('address not uniquely file-backed')
        return found.pop()

    def pointer(self,va):
        if va in self.unresolved: raise ValueError('unsupported relocation')
        if va in self.relocs: return self.relocs[va]
        return unpack('<Q',self.raw,self.offset(va,8))[0]

    def string_vas(self,name):
        needle=name.encode('utf-8')+b'\0'; start=0; result=set()
        while True:
            p=self.raw.find(needle,start)
            if p<0: return result
            for lo,hi,off,_ in self.loads:
                if off<=p and p+len(needle)<=off+(hi-lo): result.add(lo+p-off)
            start=p+1

    def name_references(self,values):
        if self.kind=='elf':
            return {slot for slot,value in self.relocs.items() if value in values and slot not in self.unresolved}
        refs=set()
        for value in values:
            needle=struct.pack('<Q',value); start=0
            while True:
                p=self.raw.find(needle,start)
                if p<0: break
                for lo,hi,off,_ in self.loads:
                    if off<=p and p+8<=off+(hi-lo) and (lo+p-off)%8==0: refs.add(lo+p-off)
                start=p+1
        return refs


def scan(binary,metadata,classes):
    version,modules=metadata_index(metadata,classes); image=Image(binary)
    result={}; summaries=[]; failures=Counter()
    for mod in modules:
        methods=mod['methods']; matches=[]; namevas=image.string_vas(mod['name'])
        for record in image.name_references(namevas):
            try:
                count=unpack('<I',binary,image.offset(record+8,4))[0]; table=image.pointer(record+16)
                if count!=len(methods) or not count or table%8: continue
                image.offset(table,count*8)
                matches.append((record,table))
            except ValueError: continue
        summary={'name':mod['name'],'method_count':len(methods),'name_occurrences':len(namevas),
                 'module_candidates':len(matches),'candidates_found':0,'skipped':{}}
        if not methods: summary['status']='no_methods'; summaries.append(summary); continue
        if len(matches)!=1:
            summary['status']='module_not_found' if not matches else 'ambiguous_module';summaries.append(summary);continue
        record,table=matches[0]; summary.update(status='resolved_candidate',record=hex(record-image.base),table=hex(table-image.base))
        skipped=Counter(); seen_tokens=set()
        for m in methods:
            token=m['token']; rid=token&0xffffff
            if token>>24!=6 or not 1<=rid<=len(methods) or rid in seen_tokens:
                skipped['invalid_or_duplicate_token']+=1; continue
            seen_tokens.add(rid)
            try: addr=image.pointer(table+(rid-1)*8)
            except ValueError: skipped['unresolved_pointer']+=1;continue
            if not addr: skipped['null_pointer']+=1;continue
            try:
                if image.kind=='elf' and addr%4: raise ValueError()
                image.offset(addr,4 if image.kind=='elf' else 1,executable=True)
            except ValueError: skipped['non_executable_or_unmapped']+=1;continue
            key=hex(addr-image.base)
            result.setdefault(key,[]).append({'method_index':m['index'],'name':m['name']})
            summary['candidates_found']+=1
        summary['skipped']=dict(skipped); failures.update(skipped); summaries.append(summary)
    report={'schema':'arc.il2cpp-address-scan.v1','binary_sha256':sha(binary),'metadata_sha256':sha(metadata),
        'metadata_version':version,'binary_format':image.kind,'address_space':image.address_space,
        'image_base':hex(image.base),'candidate_addresses':len(result),'candidate_methods':sum(map(len,result.values())),
        'modules':summaries,'unsupported_relocations':dict(image.other),'skipped':dict(failures),
        'notice':'Heuristic candidates only. Module/table consistency does not prove identity, bounds, or completeness.'}
    return report,result


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('binary');p.add_argument('metadata');p.add_argument('classes');p.add_argument('--output-prefix',required=True)
    a=p.parse_args(); binary=Path(a.binary).read_bytes(); metadata=Path(a.metadata).read_bytes(); raw=Path(a.classes).read_bytes()
    report,mapping=scan(binary,metadata,json.loads(raw));report['r2unity_json_sha256']=sha(raw)
    map_data=json.dumps(mapping,ensure_ascii=False).encode('utf-8');report['map_sha256']=sha(map_data)
    prefix=Path(a.output_prefix);map_path=Path(str(prefix)+'.map.json');report_path=Path(str(prefix)+'.report.json')
    if map_path.exists() or report_path.exists(): raise ValueError('output already exists')
    with map_path.open('xb') as f: f.write(map_data)
    with report_path.open('x',encoding='utf-8') as f: f.write(json.dumps(report,ensure_ascii=False,indent=2))
    print(json.dumps({k:v for k,v in report.items() if k!='modules'}))


if __name__=='__main__': main()
