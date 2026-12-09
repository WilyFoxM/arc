"""Verify that standalone IL2CPP inputs match entries in a supplied APK."""
import hashlib
import zipfile
from pathlib import Path
from ..core import Observation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter
from ..store import digest


def verify_apk(db, apk, binary, metadata, abi='arm64-v8a'):
    if abi not in ('arm64-v8a','armeabi-v7a','x86','x86_64'): raise ValueError('unsupported Android ABI')
    apk=Path(apk).resolve(strict=True); binary=Path(binary).resolve(strict=True); metadata=Path(metadata).resolve(strict=True)
    ah=digest(apk); expected={'binary':digest(binary),'metadata':digest(metadata)}
    suffix={'binary':'lib/'+abi+'/libil2cpp.so','metadata':'assets/bin/Data/Managed/Metadata/global-metadata.dat'}
    found={}
    with zipfile.ZipFile(apk) as archive:
        for kind,name in suffix.items():
            entries=[x for x in archive.infolist() if x.filename==name and not x.is_dir()]
            if len(entries)!=1: raise ValueError('expected exactly one APK entry: '+name)
            item=entries[0]
            if item.file_size>2*1024**3: raise ValueError('APK input exceeds size limit')
            h=hashlib.sha256()
            with archive.open(item) as f:
                for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
            found[kind]={'path':name,'sha256':h.hexdigest(),'bytes':item.file_size,'matches_supplied':h.hexdigest()==expected[kind]}
    if digest(apk)!=ah or digest(binary)!=expected['binary'] or digest(metadata)!=expected['metadata']:
        raise ValueError('inputs changed during validation')
    value={'apk_sha256':ah,'abi':abi,'inputs':found,'all_match':all(x['matches_supplied'] for x in found.values()),
           'notice':'APK byte equality does not validate decompiler output, method identity, Unity settings or runtime behavior.'}
    writer=SQLiteEvidenceWriter(db)
    sid=writer.snapshot(Snapshot('unity-apk-input-validation',apk,options={'abi':abi,'binary_sha256':expected['binary'],
        'metadata_sha256':expected['metadata'],'rule_version':1},input_sha256=ah,limitations=[value['notice']]))
    if not writer.has_snapshot_data(sid): writer.observation(Observation(sid,None,'unity_apk_input_validation',value))
    return {'snapshot_id':sid,**value}
