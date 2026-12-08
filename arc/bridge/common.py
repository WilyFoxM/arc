"""Shared binary and source utilities for existing native importers."""
import json
import struct
from pathlib import Path

def read(path): return json.loads(Path(path).read_text(encoding='utf-8-sig'))

def check_binary(writer, sha):
    if not sha or sha.lower() in ('unknown','none'): return
    for other in writer.native_binary_hashes():
        if other and other.lower() not in ('unknown','none') and other.lower()!=sha.lower():
            raise ValueError('workspace already contains observations from a different native binary')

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
