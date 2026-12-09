"""Bounded context connecting metadata, candidate source, and ELF entry bytes."""
import json


def native_method_context(db, native_snapshot_id, method_index, source_offset=0, native_offset=0, limit=10, lift_offset=0):
    if type(method_index) is not int or method_index < 0: raise ValueError('invalid method index')
    if any(type(x) is not int or x < 0 for x in (source_offset,native_offset,lift_offset)) or type(limit) is not int or not 1<=limit<=25:
        raise ValueError('invalid pagination')
    snap=db.execute("SELECT options FROM snapshots WHERE id=? AND source='native-address-candidates'",(native_snapshot_id,)).fetchone()
    if snap is None: raise ValueError('unknown native candidate snapshot')
    options=json.loads(snap['options']); metadata_sid=options['metadata_snapshot_id']
    method_id='r2unity-method:'+options['metadata_sha256']+':'+str(method_index)
    row=db.execute("SELECT id,data FROM observations WHERE snapshot_id=? AND entity_id=? AND kind='metadata_method_candidate'",(native_snapshot_id,method_id)).fetchone()
    if row is None:
        row=db.execute('''SELECT o.id,o.data FROM observations o JOIN snapshots s ON s.id=o.snapshot_id
            WHERE o.entity_id=? AND o.kind='r2unity_method' AND json_extract(s.options,'$.metadata_snapshot_id')=?
            ORDER BY o.id DESC LIMIT 1''',(method_id,metadata_sid)).fetchone()
    if row is None: return {'error':'method is not indexed in this metadata snapshot','method_index':method_index}
    method=json.loads(row['data']); type_id=method['declaring_type_id']
    native=db.execute('''SELECT r.id,r.target_id,r.location,o.id AS observation_id,o.data
        FROM relations r LEFT JOIN observations o ON o.snapshot_id=r.snapshot_id AND o.entity_id=r.target_id
        AND o.kind='native_entry_instruction' WHERE r.snapshot_id=? AND r.source_id=?
        AND r.kind='candidate_native_address' ORDER BY r.id LIMIT ? OFFSET ?''',
        (native_snapshot_id,method_id,limit+1,native_offset)).fetchall()
    sources=db.execute('''SELECT r.id,r.target_id,e.name,e.metadata,r.location,r.data,mc.value AS method_match,
        json_extract(so.data,'$.source_observation_id') AS source_observation_id
        FROM relations r JOIN snapshots s ON s.id=r.snapshot_id JOIN entities e ON e.id=r.target_id
        LEFT JOIN observations so ON so.id=json_extract(r.data,'$.syntax_observation_id'),
        json_each(r.data,'$.method_candidates') mc
        WHERE r.kind='candidate_source_declaration' AND r.source_id=?
        AND json_extract(s.options,'$.metadata_snapshot_id')=? AND json_extract(s.options,'$.rule_version')=2
        AND json_extract(mc.value,'$.metadata_method_index')=? ORDER BY r.id DESC LIMIT ? OFFSET ?''',
        (type_id,metadata_sid,method_index,limit+1,source_offset)).fetchall()
    def page(items,offset): return {'items':items[:limit], 'offset':offset,
        'next_offset':offset+limit if len(items)>limit else None,'truncated':len(items)>limit}
    nitems=[]
    for r in native:
        data=json.loads(r['data']) if r['data'] else None
        bodies=db.execute("SELECT id,snapshot_id,data FROM observations WHERE entity_id=? AND kind='native_body' ORDER BY id LIMIT 6",(r['target_id'],)).fetchall()
        inventory=[]
        for body in bodies[:5]:
            value=json.loads(body['data'])
            refs=db.execute("""SELECT o.id,o.snapshot_id FROM observations o JOIN snapshots s ON s.id=o.snapshot_id
                WHERE o.entity_id=? AND ((o.kind='pe_body_references' AND json_extract(s.options,'$.body_observation_id')=?)
                OR (o.kind='elf_slice_calls' AND o.location=?)) ORDER BY o.id LIMIT 6""",
                (r['target_id'],body['id'],'body:'+str(body['id']))).fetchall()
            inventory.append({'observation_id':body['id'],'snapshot_id':body['snapshot_id'],
                              'boundary':value.get('boundary'),'stop_reason':value.get('stop_reason'),
                              'method_index':value.get('method_index'),'native_snapshot_id':value.get('native_snapshot_id'),
                              'reference_observations':[dict(x) for x in refs[:5]],'references_truncated':len(refs)>5})
        nitems.append({'relation_id':r['id'],'entity_id':r['target_id'],'address':r['location'],
                       'instruction_observation_id':r['observation_id'],'instruction':data,
                       'body_observations':inventory,'body_inventory_truncated':len(bodies)>5})
    sitems=[]
    for r in sources:
        data=json.loads(r['data']); match=json.loads(r['method_match']); choices=match['source_candidates']
        source_meta=json.loads(r['metadata']); relative=source_meta.get('relative_path','').replace('\\','/')
        assembly=relative.split('/')[0] if '/' in relative else None
        assembly_checks=db.execute('''SELECT o.id,o.snapshot_id FROM observations o JOIN snapshots s ON s.id=o.snapshot_id
            WHERE o.kind='assembly_compile_check' AND json_extract(s.options,'$.source_root')=?
            AND json_extract(s.options,'$.assembly')=? ORDER BY o.id DESC LIMIT 6''',(source_meta.get('root'),assembly)).fetchall()
        sitems.append({'relation_id':r['id'],'source_entity_id':r['target_id'],'source_path':r['name'][:1000],
            'syntax_observation_id':data['syntax_observation_id'],'source_observation_id':r['source_observation_id'],'type_line':data['source_type_line'],
            'parse_status':data['source_parse_status'],'candidate_lines':[x['line'] for x in choices[:25]],
            'candidate_line_count':len(choices),'candidate_lines_truncated':len(choices)>25,
            'metadata_same_signature_count':match.get('metadata_methods_with_name_and_parameter_count'),
            'assembly_compile_checks':[dict(x) for x in assembly_checks[:5]],'assembly_checks_truncated':len(assembly_checks)>5})
    m=method['method']
    layouts=db.execute('''SELECT o.id,o.snapshot_id FROM observations o JOIN snapshots s ON s.id=o.snapshot_id
        WHERE o.entity_id=? AND o.kind='pe_field_layout_candidate'
        AND json_extract(s.options,'$.metadata_snapshot_id')=? AND json_extract(s.options,'$.binary_sha256')=?
        ORDER BY o.id LIMIT 6''',(type_id,metadata_sid,options['binary_sha256'])).fetchall()
    checks=db.execute("SELECT id,snapshot_id FROM observations WHERE entity_id=? AND kind='compile_check' ORDER BY id LIMIT 6",(method_id,)).fetchall()
    lifted=db.execute('''SELECT r.id AS relation_id,r.data AS relation_data,o.id AS observation_id,o.snapshot_id,
        json_extract(o.data,'$.has_body') AS has_body,json_array_length(json_extract(o.data,'$.instructions')) AS instruction_count
        FROM relations r JOIN snapshots s ON s.id=r.snapshot_id JOIN observations o ON o.snapshot_id=r.snapshot_id AND o.entity_id=r.target_id
        WHERE r.source_id=? AND r.kind='candidate_lifted_method' AND o.kind='rewind_il_method'
        AND json_extract(s.options,'$.metadata_snapshot_id')=? AND json_extract(s.options,'$.binary_sha256')=?
        ORDER BY json_extract(s.options,'$.rule_version') DESC,r.id DESC LIMIT ? OFFSET ?''',
        (method_id,metadata_sid,options['binary_sha256'],limit+1,lift_offset)).fetchall()
    litems=[{'relation_id':x['relation_id'],'observation_id':x['observation_id'],'snapshot_id':x['snapshot_id'],
             'has_body':bool(x['has_body']) if x['has_body'] is not None else None,'instruction_count':x['instruction_count'],
             'association':json.loads(x['relation_data'])} for x in lifted]
    return {'method_index':method_index,'metadata_method_id':method_id,'metadata_observation_id':row['id'],
        'metadata_snapshot_id':metadata_sid,'native_snapshot_id':native_snapshot_id,
        'binary_sha256':options['binary_sha256'],'metadata_sha256':options['metadata_sha256'],
        'method_name':str(m.get('name',''))[:1000],'parameter_count':m.get('parameter_count'),
        'field_layout_observations':[dict(x) for x in layouts[:5]],'field_layout_inventory_truncated':len(layouts)>5,
        'compile_check_observations':[dict(x) for x in checks[:5]],'compile_check_inventory_truncated':len(checks)>5,
        'source':page(sitems,source_offset),'native':page(nitems,native_offset),'lifted':page(litems,lift_offset),
        'native_mapping_status':'candidate_present' if native else 'no_indexed_candidate' if native_offset==0 else 'page_empty',
        'notice':'Source and native addresses are unverified candidates; entry bytes do not establish method boundaries or behavior.'}
