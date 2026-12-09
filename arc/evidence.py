"""Validate typed references against a caller-provided packet and workspace scope."""
import json
import re
from .evidence_scope import links_for, observation_scope


def assess_agent_result(format_result, reference_result, assessments):
    """Keep independently reported review, compilation, and behavior outcomes separate."""
    axes = ('explanation', 'compilation', 'behavior')
    if not isinstance(assessments, dict) or set(assessments) - set(axes):
        raise ValueError('assessments may contain explanation, compilation and behavior only')
    results = {}
    for axis in axes:
        item = assessments.get(axis, {'status': 'not_evaluated', 'evidence': ''})
        if (not isinstance(item, dict) or set(item) != {'status', 'evidence'} or
                item['status'] not in ('passed', 'failed', 'not_evaluated') or
                not isinstance(item['evidence'], str) or len(item['evidence']) > 2000 or
                (item['status'] != 'not_evaluated' and not item['evidence'].strip())):
            raise ValueError('each assessment requires status and evidence; evaluated outcomes require evidence')
        results[axis] = dict(item, origin='caller_reported')
    results['format'] = {'status': 'passed' if format_result['format_valid'] else 'failed', 'details': format_result}
    results['references'] = {'status': 'passed' if reference_result['all_valid'] else 'failed', 'details': reference_result}
    return {'axes': results, 'overall_acceptance': 'not_decided',
            'notice': 'Format and references are mechanically checked. Other assessments are caller reports, not executed or independently verified. No overall acceptance or equivalence is inferred.'}


def validate_response_format(finish_reason, content, required_fields):
    """Validate the transport outcome and top-level JSON shape, not the answer's meaning."""
    if not isinstance(required_fields,list) or len(required_fields)>50 or any(not isinstance(x,str) or not x or len(x)>128 for x in required_fields):
        raise ValueError('required_fields must contain at most 50 non-empty names')
    errors=[]; missing=[]
    if finish_reason!='stop': errors.append('finish_reason_not_stop')
    if not isinstance(content,str) or not content.strip(): errors.append('empty_content')
    elif len(content)>1000000: errors.append('content_too_large')
    else:
        def reject_constant(value): raise ValueError('non-finite JSON number: '+value)
        try: parsed=json.loads(content,parse_constant=reject_constant)
        except (ValueError,RecursionError): errors.append('invalid_json')
        else:
            if not isinstance(parsed,dict): errors.append('json_not_object')
            else:
                missing=[name for name in required_fields if name not in parsed]
                if missing: errors.append('missing_required_fields')
    return {'format_valid':not errors,'errors':errors,'missing_fields':missing,
            'notice':'This checks completion and JSON shape only, not evidence, correctness, executability or semantic equivalence.'}


def validate_references(db, entity_id, references, packet):
    if not db.execute('SELECT 1 FROM entities WHERE id=?',(entity_id,)).fetchone():
        raise ValueError('unknown selected entity')
    if not isinstance(references,list) or len(references)>100: raise ValueError('references must contain at most 100 items')
    for key in ('observation_ids','relation_ids','method_indices'):
        values=packet.get(key)
        if not isinstance(values,list) or len(values)>1000 or any(type(x) is not int or x<0 for x in values):
            raise ValueError(key+' must be a list of at most 1000 non-negative integers')
    packet_sets={key:set(packet[key]) for key in ('observation_ids','relation_ids','method_indices')}
    packet_ops=packet.get('pcode_operations')
    if not isinstance(packet_ops,list) or len(packet_ops)>1000: raise ValueError('pcode_operations must be a list of at most 1000 operation keys')
    supplied_ops=set()
    for op in packet_ops:
        if (not isinstance(op,dict) or set(op)!={'id','address','time'} or type(op['id']) is not int or op['id']<0 or
            not isinstance(op['address'],str) or not re.fullmatch(r'(?:0[xX])?[0-9a-fA-F]+',op['address']) or
            type(op['time']) is not int or op['time']<0): raise ValueError('invalid packet P-code operation key')
        supplied_ops.add((op['id'],int(op['address'],16),op['time']))
    packet_usages=packet.get('usage_entries',[])
    if not isinstance(packet_usages,list) or len(packet_usages)>1000: raise ValueError('usage_entries must contain at most 1000 keys')
    supplied_usages=set()
    for usage in packet_usages:
        if (not isinstance(usage,dict) or set(usage)!={'id','slot'} or type(usage['id']) is not int or usage['id']<0 or
                not isinstance(usage['slot'],str) or not usage['slot'] or len(usage['slot'])>128):
            raise ValueError('invalid packet usage key')
        supplied_usages.add((usage['id'],usage['slot']))
    candidates=links_for(db,entity_id)
    scope={entity_id:[]}
    for link in candidates:
        other=link['target_id'] if link['source_id']==entity_id else link['source_id']
        scope.setdefault(other,[]).append(link['id'])
    graph_cache={}
    results=[]
    for ref in references:
        result={'reference':ref,'valid':False,'errors':[]}
        errors=result['errors']
        if not isinstance(ref,dict):
            errors.append('reference_must_be_object'); results.append(result); continue
        kind=ref.get('kind'); identifier=ref.get('id')
        expected=({'kind','id','address','time'} if kind=='pcode_operation' else
                  {'kind','id','slot'} if kind=='dossier_usage' else {'kind','id'})
        if set(ref)!=expected: errors.append('invalid_fields')
        if kind not in ('observation','relation','method_index','pcode_operation','dossier_usage'):
            errors.append('unknown_reference_kind'); results.append(result); continue
        if type(identifier) is not int or identifier<0:
            errors.append('id_must_be_nonnegative_integer'); results.append(result); continue
        packet_key={'observation':'observation_ids','pcode_operation':'observation_ids','dossier_usage':'observation_ids','relation':'relation_ids','method_index':'method_indices'}[kind]
        if identifier not in packet_sets[packet_key]: errors.append('not_in_supplied_packet')
        if kind=='method_index':
            if entity_id!='metadata:method:'+str(identifier) and not (entity_id.startswith('r2unity-method:') and entity_id.rsplit(':',1)[-1]==str(identifier)):
                errors.append('method_index_does_not_match_selected_entity')
            result['scope']='selected_entity' if not errors else None
        elif kind=='relation':
            row=db.execute('SELECT id,source_id,target_id,kind FROM relations WHERE id=?',(identifier,)).fetchone()
            if row is None: errors.append('relation_not_found')
            else:
                endpoints={row['source_id'],row['target_id']}
                if entity_id in endpoints: result['scope']='selected_entity'
                else:
                    nearby=sorted(endpoints.intersection(scope))
                    if not nearby: errors.append('relation_outside_selected_scope')
                    else:
                        result['scope']='candidate_address'; result['via_candidate_relation_ids']=sorted({i for entity in nearby for i in scope[entity]})
                        if not set(result['via_candidate_relation_ids']).intersection(packet_sets['relation_ids']): errors.append('candidate_link_not_in_supplied_packet')
        else:
            row=db.execute('SELECT o.id,o.entity_id,o.kind,o.data,o.snapshot_id,s.options,s.source FROM observations o JOIN snapshots s ON s.id=o.snapshot_id WHERE o.id=?',(identifier,)).fetchone()
            if row is None: errors.append('observation_not_found')
            else:
                owner=row['entity_id']; result['observation_kind']=row['kind']; result['entity_id']=owner
                scope_name,via=observation_scope(db,entity_id,row,candidates,packet_sets['relation_ids'],packet_sets['observation_ids'])
                if scope_name:
                    result['scope']=scope_name
                    if via: result['via_candidate_relation_ids']=via
                else:
                    possible,_=observation_scope(db,entity_id,row,candidates,{link['id'] for link in candidates},packet_sets['observation_ids'])
                    errors.append('candidate_link_not_in_supplied_packet' if possible else 'observation_outside_selected_scope')
                if kind=='pcode_operation':
                    addr=ref.get('address'); time=ref.get('time')
                    if not isinstance(addr,str) or not re.fullmatch(r'(?:0[xX])?[0-9a-fA-F]+',addr): errors.append('invalid_pcode_address')
                    if type(time) is not int or time<0: errors.append('invalid_pcode_time')
                    if row['kind']!='ghidra_high_pcode': errors.append('not_high_pcode_observation')
                    elif not any(x in errors for x in ('invalid_pcode_address','invalid_pcode_time')):
                        if (identifier,int(addr,16),time) not in supplied_ops: errors.append('pcode_operation_not_in_supplied_packet')
                        if identifier not in graph_cache: graph_cache[identifier]=json.loads(row['data']).get('operations',[])
                        wanted=int(addr,16)
                        matches=[op for op in graph_cache[identifier] if int(op['address'],16)==wanted and op.get('time')==time]
                        if len(matches)!=1: errors.append('pcode_operation_not_unique_or_missing')
                        else:
                            result['opcode']=matches[0].get('opcode')
                            result['anchor_in_verified_instructions']=matches[0].get('anchor_in_verified_instructions')
                elif kind=='dossier_usage':
                    slot=ref.get('slot')
                    if not isinstance(slot,str) or not slot or len(slot)>128:
                        errors.append('invalid_usage_slot')
                    elif row['kind']!='native_dossier':
                        errors.append('not_native_dossier_observation')
                    else:
                        if (identifier,slot) not in supplied_usages: errors.append('usage_not_in_supplied_packet')
                        data=json.loads(row['data']); usages=data.get('usages',{}) if isinstance(data,dict) else {}
                        if not isinstance(usages,dict) or slot not in usages: errors.append('usage_slot_not_found')
                        else: result['usage_status']='unverified_dossier_annotation'
        result['valid']=not errors
        results.append(result)
    return {'entity_id':entity_id,'references':results,'all_valid':bool(results) and all(x['valid'] for x in results),
            'notice':'Checks packet inclusion, typed identifiers, one-hop ownership, operation and usage keys only. The caller must supply the actual packet manifest. Candidate links and dossier usages do not confirm identity, claims, completeness, or behavior.'}
