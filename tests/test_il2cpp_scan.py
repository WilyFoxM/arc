import struct
import unittest
import json
import tempfile
from pathlib import Path
from arc.bridge.il2cpp_scan import scan
from arc.bridge.native_candidates import import_native_candidates
from arc.bridge.r2unity import import_classes
from arc.core.sqlite import SQLiteEvidenceWriter
from arc.store import connect


def metadata():
    raw=bytearray(500); struct.pack_into('<II',raw,0,0xfab11baf,31)
    strings=b'Example.dll\0Run\0'; raw[300:300+len(strings)]=strings
    struct.pack_into('<II',raw,8+2*8,300,len(strings))
    struct.pack_into('<II',raw,8+5*8,340,36)
    struct.pack_into('<II',raw,8+19*8,0,0)
    struct.pack_into('<II',raw,8+20*8,380,40)
    struct.pack_into('<II',raw,340,len(b'Example.dll\0'),0)
    struct.pack_into('<I',raw,340+24,0x06000001)
    struct.pack_into('<IIII',raw,380,0,0,0,1)
    return bytes(raw)


def classes():
    return {'ok':True,'version':31,'types':1,'methods':1,'classes':[
        {'index':0,'name':'Example.A','fields':[],'methods':[{'index':0,'name':'Run','token':'0x06000001'}]}]}


def metadata39():
    raw=bytearray(800);struct.pack_into('<II',raw,0,0xfab11baf,39)
    strings=b'Example.dll\0Run\0';raw[500:500+len(strings)]=strings
    for section,values in {2:(500,len(strings),2),5:(550,24,1),10:(600,9,1),
                           14:(610,1,1),19:(620,1,1),20:(650,34,1)}.items():
        struct.pack_into('<III',raw,8+section*12,*values)
    struct.pack_into('<I',raw,550,len(b'Example.dll\0'));raw[554]=0
    struct.pack_into('<I',raw,562,0x06000001)
    struct.pack_into('<II',raw,650,0,0);raw[658]=0;struct.pack_into('<I',raw,659,1)
    return bytes(raw)


def pe():
    b=bytearray(0x800);b[:2]=b'MZ';struct.pack_into('<I',b,60,0x80);b[0x80:0x84]=b'PE\0\0'
    struct.pack_into('<HH',b,0x84,0x8664,2);struct.pack_into('<H',b,0x94,0xf0)
    opt=0x98;struct.pack_into('<H',b,opt,0x20b);base=0x180000000;struct.pack_into('<Q',b,opt+24,base)
    sec=opt+0xf0;struct.pack_into('<III',b,sec+12,0x1000,0x400,0x200);struct.pack_into('<I',b,sec+36,0x40000000)
    struct.pack_into('<III',b,sec+40+12,0x2000,0x200,0x600);struct.pack_into('<I',b,sec+40+36,0x60000000)
    b[0x210:0x21c]=b'Example.dll\0';struct.pack_into('<Q',b,0x240,base+0x1010)
    struct.pack_into('<I',b,0x248,1);struct.pack_into('<Q',b,0x250,base+0x1080)
    struct.pack_into('<Q',b,0x280,base+0x2000);b[0x600]=0xc3
    return b


def elf():
    b=bytearray(0x700);b[:6]=b'\x7fELF\x02\x01';struct.pack_into('<H',b,18,183)
    struct.pack_into('<QQ',b,32,64,0x500);struct.pack_into('<HHHHH',b,54,56,2,64,2,0)
    struct.pack_into('<IIQQQQQQ',b,64,1,6,0x200,0x1000,0,0x200,0x200,8)
    struct.pack_into('<IIQQQQQQ',b,120,1,5,0x400,0x2000,0,0x40,0x40,8)
    b[0x210:0x21c]=b'Example.dll\0';struct.pack_into('<I',b,0x248,1);b[0x400:0x404]=bytes.fromhex('c0035fd6')
    struct.pack_into('<IIQQQQIIQQ',b,0x540,0,4,0,0,0x600,72,0,0,8,24)
    for i,(slot,value) in enumerate([(0x1040,0x1010),(0x1050,0x1080),(0x1080,0x2000)]):
        struct.pack_into('<QQq',b,0x600+24*i,slot,1027,value)
    return b


class ScanTests(unittest.TestCase):
    def test_compact_v39_metadata(self):
        c=classes();c['version']=39
        report,mapping=scan(pe(),metadata39(),c)
        self.assertEqual(report['metadata_version'],39)
        self.assertEqual(mapping['0x2000'][0]['method_index'],0)

    def test_import_pe_rva_and_decode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); binary=root/'game.dll';binary.write_bytes(pe())
            meta=root/'metadata';meta.write_bytes(metadata())
            exported=root/'classes.json';exported.write_text(json.dumps(classes()))
            mapping=root/'map.json';mapping.write_text(json.dumps(scan(pe(),metadata(),classes())[1]))
            db=connect(root/'workspace.sqlite')
            try:
                sid=import_classes(SQLiteEvidenceWriter(db),exported,meta,binary,'test')['snapshot_id']
                report=import_native_candidates(db,mapping,sid,meta,binary)
                self.assertEqual(report['address_check'],'file_backed_executable_pe_rva')
                data=json.loads(db.execute("select data from observations where kind='native_entry_instruction'").fetchone()[0])
                self.assertEqual((data['address'],data['address_space'],data['bytes'],data['mnemonic']),('0x2000','pe_rva','c3','ret'))
            finally: db.close()

    def test_elf_relative_relocations(self):
        b=elf(); report,mapping=scan(b,metadata(),classes())
        self.assertEqual(report['address_space'],'elf_va')
        self.assertEqual(mapping,{'0x2000':[{'method_index':0,'name':'Example.A::Run'}]})
        struct.pack_into('<Q',b,0x600+24*2+8,257)
        report,mapping=scan(b,metadata(),classes())
        self.assertEqual(mapping,{})
        self.assertEqual(report['skipped'],{'unresolved_pointer':1})

    def test_pe_rva_and_ambiguous_module(self):
        b=pe(); report,mapping=scan(b,metadata(),classes())
        self.assertEqual(report['address_space'],'pe_rva')
        self.assertEqual(mapping,{'0x2000':[{'method_index':0,'name':'Example.A::Run'}]})
        struct.pack_into('<Q',b,0x2a0,0x180001010);struct.pack_into('<I',b,0x2a8,1)
        struct.pack_into('<Q',b,0x2b0,0x180001080)
        report,mapping=scan(b,metadata(),classes())
        self.assertEqual(mapping,{})
        self.assertEqual(report['modules'][0]['status'],'ambiguous_module')

    def test_mismatch_and_unsupported_version(self):
        c=classes();c['classes'][0]['methods'][0]['name']='Wrong'
        with self.assertRaises(ValueError): scan(pe(),metadata(),c)
        b=bytearray(metadata());struct.pack_into('<I',b,4,42)
        with self.assertRaises(ValueError): scan(pe(),b,classes())
