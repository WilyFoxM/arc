"""Conservative candidate-link scope shared by evidence packets and validators."""
import json


def links_for(db, entity_id):
    links=db.execute("SELECT r.*,s.options AS snapshot_options,s.source AS snapshot_source FROM relations r JOIN snapshots s ON s.id=r.snapshot_id WHERE r.kind IN ('candidate_address','candidate_native_address','candidate_lifted_method') AND (r.source_id=? OR r.target_id=?)",(entity_id,entity_id)).fetchall()
    result=[]
    for row in links:
        link=dict(row)
        if link['kind']=='candidate_native_address':
            data=json.loads(link['data']); opts=json.loads(link['snapshot_options']); idx=data.get('method_index')
            sha=opts.get('binary_sha256'); metadata_sha=opts.get('metadata_sha256'); space=opts.get('address_space')
            if (link['snapshot_source']!='native-address-candidates' or type(idx) is not int or not sha or not metadata_sha or space not in ('pe_rva','elf_va') or
                data.get('binary_sha256')!=sha or data.get('metadata_snapshot_id')!=opts.get('metadata_snapshot_id') or
                link['source_id']!='r2unity-method:'+metadata_sha+':'+str(idx)):
                continue
            try: address=hex(int(link['location'],0))
            except (TypeError,ValueError): continue
            if link['target_id']!='native-address:'+sha+':'+space+':'+address: continue
        elif link['kind']=='candidate_lifted_method':
            data=json.loads(link['data']); opts=json.loads(link['snapshot_options']); idx=data.get('metadata_method_index')
            if (link['snapshot_source']!='rewind-il' or type(idx) is not int or not opts.get('metadata_sha256') or
                data.get('binary_sha256')!=opts.get('binary_sha256') or data.get('metadata_snapshot_id')!=opts.get('metadata_snapshot_id') or
                link['source_id']!='r2unity-method:'+opts['metadata_sha256']+':'+str(idx) or
                not link['target_id'].startswith('rewind-il-method:')):
                continue
        result.append(link)
    return result


def observation_scope(db, entity_id, row, links, relation_ids, observation_ids):
    owner=row['entity_id']
    if owner==entity_id: return 'selected_entity',[]
    selected=[link for link in links if link['id'] in relation_ids and owner in (link['source_id'],link['target_id'])]
    for link in selected:
        if link['kind']=='candidate_address': return 'candidate_address',[link['id']]
        if link['kind']=='candidate_lifted_method':
            if row['source']=='rewind-il' and row['kind']=='rewind_il_method' and row['snapshot_id']==link['snapshot_id']:
                return 'candidate_lifted_method',[link['id']]
            continue
        opts=json.loads(link['snapshot_options']); link_data=json.loads(link['data']); data=json.loads(row['data']); settings=json.loads(row['options'])
        sha=opts.get('binary_sha256')
        if not sha or not opts.get('metadata_snapshot_id'): continue
        if row['kind']=='native_entry_instruction' and row['source']=='native-address-candidates' and row['snapshot_id']==link['snapshot_id'] and data.get('binary_sha256')==sha:
            return 'candidate_native_address',[link['id']]
        if row['kind']=='native_body' and row['source']=='pe-native-body' and data.get('native_snapshot_id')==link['snapshot_id'] and settings.get('native_snapshot_id')==link['snapshot_id'] and data.get('binary_sha256')==sha and settings.get('binary_sha256')==sha and data.get('method_index')==link_data.get('method_index')==settings.get('method_index') and type(link_data.get('method_index')) is int:
            return 'candidate_native_address',[link['id']]
        if row['kind']=='native_body' and row['source']=='elf-native-slices' and data.get('native_snapshot_id')==link['snapshot_id'] and settings.get('native_snapshot_id')==link['snapshot_id'] and data.get('binary_sha256')==sha and settings.get('binary_sha256')==sha and type(link_data.get('method_index')) is int and link_data['method_index'] in data.get('method_indices',[]):
            return 'candidate_native_address',[link['id']]
        if row['kind']=='pe_body_references' and row['source']=='pe-body-references':
            body_id=data.get('body_observation_id')
            body=db.execute("SELECT o.entity_id,o.snapshot_id,o.data,o.kind,s.source,s.options FROM observations o JOIN snapshots s ON s.id=o.snapshot_id WHERE o.id=? AND o.kind='native_body'",(body_id,)).fetchone()
            if body and settings.get('body_observation_id')==body_id:
                scoped,_=observation_scope(db,entity_id,body,[link],{link['id']},observation_ids)
                if scoped=='candidate_native_address': return scoped,[link['id']]
    if row['kind']=='pe_field_layout_candidate' and row['source']=='pe-field-layout-candidate':
        layout=json.loads(row['data']); settings=json.loads(row['options'])
        for link in links:
            if link['kind']!='candidate_native_address' or link['id'] not in relation_ids or link['source_id']!=entity_id: continue
            opts=json.loads(link['snapshot_options']); sha=opts.get('binary_sha256'); meta=opts.get('metadata_snapshot_id')
            if (not sha or not meta or layout.get('binary_sha256')!=sha or settings.get('binary_sha256')!=sha or
                layout.get('metadata_snapshot_id')!=meta or settings.get('metadata_snapshot_id')!=meta or
                layout.get('type_index')!=settings.get('type_index')): continue
            for ident in observation_ids:
                method=db.execute("SELECT entity_id,snapshot_id,data FROM observations WHERE id=? AND kind='metadata_method_candidate'",(ident,)).fetchone()
                if method and method['entity_id']==entity_id and method['snapshot_id']==link['snapshot_id']:
                    value=json.loads(method['data'])
                    if value.get('declaring_type_id')==owner and value.get('metadata_snapshot_id')==meta:
                        return 'candidate_declaring_type',[link['id']]
    return None,[]
