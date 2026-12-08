"""Import adapters for metadata and auxiliary source formats."""
import json
from pathlib import Path
from .store import snapshot, entity, observation, relation, already, digest
from .bridge.common import read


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
