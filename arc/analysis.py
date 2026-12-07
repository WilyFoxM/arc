"""Bounded, conservative views of imported Ghidra evidence."""
import json
from collections import deque


def _address(value):
    try:
        return int(value, 16)
    except (ValueError, TypeError):
        return None


def instruction_cfg(function):
    """Approximate reachable control flow from exported instructions and Ghidra references."""
    instructions = function.get('instructions', [])
    by_address = {_address(i.get('address')): i for i in instructions}
    by_address.pop(None, None)
    refs = {}
    for ref in function.get('references', []):
        refs.setdefault(_address(ref.get('from')), []).append(ref)
    entry = _address(function.get('address'))
    edges, unresolved = [], []
    for address, ins in sorted(by_address.items()):
        mnemonic = ins.get('text', ins.get('mnemonic', '')).strip().split(' ', 1)[0].lower()
        size = len(bytes.fromhex(ins.get('bytes', ''))) if ins.get('bytes') else ins.get('size', 4)
        following = address + size
        local_refs = refs.get(address, [])
        jumps = [r for r in local_refs if r.get('type') in ('UNCONDITIONAL_JUMP', 'CONDITIONAL_JUMP')]
        if mnemonic in ('b', 'br', 'ret', 'eret') or mnemonic.startswith(('b.', 'cbz', 'cbnz', 'tbz', 'tbnz')):
            for ref in jumps:
                target = _address(ref.get('to'))
                edges.append({'from': hex(address), 'to': hex(target) if target is not None else ref.get('to'),
                              'kind': 'branch', 'internal': target in by_address, 'reference': ref})
            if mnemonic != 'ret' and mnemonic != 'eret' and not jumps:
                unresolved.append(hex(address))
            if mnemonic in ('b', 'br', 'ret', 'eret'):
                continue
        if following in by_address:
            edges.append({'from': hex(address), 'to': hex(following), 'kind': 'fallthrough', 'internal': True})
        elif mnemonic not in ('b', 'br', 'ret', 'eret'):
            unresolved.append(hex(address))
    outgoing = {}
    for edge in edges:
        if edge['internal']:
            outgoing.setdefault(int(edge['from'], 16), []).append(int(edge['to'], 16))
    visited = set()
    queue = deque([entry] if entry in by_address else [])
    while queue:
        current = queue.popleft()
        if current in visited: continue
        visited.add(current)
        queue.extend(outgoing.get(current, []))
    hypotheses = []
    for edge in edges:
        source = int(edge['from'], 16)
        ref = edge.get('reference', {})
        ins = by_address[source]
        mnemonic = ins.get('text', ins.get('mnemonic', '')).strip().split(' ', 1)[0].lower()
        if (source in visited and mnemonic == 'b' and not edge['internal'] and
                ref.get('type') == 'UNCONDITIONAL_JUMP' and _address(ref.get('to')) is not None):
            hypotheses.append({'from': edge['from'], 'to': edge['to'], 'reference': ref,
                               'status': 'hypothesis', 'basis': 'reachable_direct_external_branch',
                               'limitations': ['Reachability is an approximation; function boundaries, target identity and semantic tail call are unverified.']})
    return {'entry': hex(entry) if entry is not None else None, 'edges': edges,
            'reachable_addresses': [hex(a) for a in sorted(visited)],
            'unresolved_addresses': sorted(set(unresolved)), 'tail_call_hypotheses': hypotheses,
            'notice': 'Instruction CFG is approximate; indirect branches, no-return calls, boundaries and semantics are not established.'}


def method_packet(db, entity_id, observation_ids, relation_ids, instruction_limit=200, operation_limit=100, usage_selections=None):
    """Build a bounded packet from explicitly selected observations and relations."""
    if not 1 <= instruction_limit <= 500 or not 1 <= operation_limit <= 200:
        raise ValueError('instruction_limit must be 1..500 and operation_limit 1..200')
    for values in (observation_ids, relation_ids):
        if not isinstance(values, list) or len(values) > 50 or any(type(v) is not int or v < 0 for v in values):
            raise ValueError('IDs must be lists of at most 50 non-negative integers')
        if len(values) != len(set(values)): raise ValueError('duplicate IDs')
    usage_selections = [] if usage_selections is None else usage_selections
    if not isinstance(usage_selections, list) or len(usage_selections) > 100:
        raise ValueError('usage_selections must be a list of at most 100 keys')
    selections = {}
    for selection in usage_selections:
        if (not isinstance(selection, dict) or set(selection) != {'id', 'slot'} or
                type(selection['id']) is not int or selection['id'] not in observation_ids or
                not isinstance(selection['slot'], str) or not selection['slot'] or len(selection['slot']) > 128):
            raise ValueError('each usage selection requires a selected observation ID and exact slot key')
        slots = selections.setdefault(selection['id'], [])
        if selection['slot'] in slots: raise ValueError('duplicate usage selection')
        slots.append(selection['slot'])
    if not db.execute('SELECT 1 FROM entities WHERE id=?', (entity_id,)).fetchone(): raise ValueError('unknown entity')
    links = db.execute("SELECT * FROM relations WHERE kind='candidate_address' AND (source_id=? OR target_id=?)", (entity_id, entity_id)).fetchall()
    scope = {entity_id: []}
    for link in links:
        other = link['target_id'] if link['source_id'] == entity_id else link['source_id']
        scope.setdefault(other, []).append(link['id'])
    included = set(relation_ids)
    relations = []
    for ident in relation_ids:
        row = db.execute('SELECT r.*,s.source,s.input_sha256 FROM relations r JOIN snapshots s ON s.id=r.snapshot_id WHERE r.id=?', (ident,)).fetchone()
        if row is None: raise ValueError('unknown relation')
        endpoints = {row['source_id'], row['target_id']}
        if entity_id not in endpoints:
            nearby = endpoints.intersection(scope)
            if not nearby or not any(included.intersection(scope[x]) for x in nearby): raise ValueError('relation outside supplied candidate scope')
        item = dict(row); item['data'] = json.loads(item['data']); relations.append(item)
    observations = []
    manifest_ops = []
    manifest_usages = []
    for ident in observation_ids:
        row = db.execute('SELECT o.*,s.source,s.version,s.input_sha256,s.options,s.limitations FROM observations o JOIN snapshots s ON s.id=o.snapshot_id WHERE o.id=?', (ident,)).fetchone()
        if row is None: raise ValueError('unknown observation')
        owner = row['entity_id']
        if owner not in scope or (owner != entity_id and not included.intersection(scope[owner])): raise ValueError('observation outside supplied candidate scope')
        data = json.loads(row['data'])
        if ident in selections and (row['kind'] != 'native_dossier' or not isinstance(data, dict)):
            raise ValueError('usage selections require a native_dossier observation')
        item = {k: row[k] for k in ('id', 'entity_id', 'kind', 'location', 'snapshot_id', 'source', 'version', 'input_sha256')}
        item['options'] = json.loads(row['options']); item['limitations'] = json.loads(row['limitations'])
        item['scope'] = 'selected_entity' if owner == entity_id else 'candidate_address'
        if row['kind'] == 'ghidra_high_pcode':
            ops = [op for op in data.get('operations', []) if op.get('anchor_in_verified_instructions') is True]
            control = [op for op in ops if op.get('opcode') in ('BRANCH', 'CBRANCH', 'BRANCHIND', 'CALL', 'CALLIND', 'RETURN')]
            # Include direct definitions of control inputs when anchored to verified bytes.
            needed = {(v.get('definition') or {}).get('address', '') + ':' + str((v.get('definition') or {}).get('time')) for op in control for v in op.get('inputs', []) if isinstance(v, dict)}
            selected = [op for op in ops if op in control or (op.get('address', '') + ':' + str(op.get('time'))) in needed]
            selected = selected[:operation_limit]
            item['data'] = {'operations': selected, 'verification': data.get('verification'),
                            'verified_instruction_count': data.get('verified_instruction_count'),
                            'outside_verified_instructions': data.get('outside_verified_instructions')}
            item['selection'] = {'strategy': 'verified_anchor_control_and_direct_input_definitions', 'eligible': len(ops), 'selected': len(selected), 'truncated': len(control) > operation_limit or len([op for op in ops if op in control or (op.get('address', '') + ':' + str(op.get('time'))) in needed]) > operation_limit}
            manifest_ops.extend({'id': ident, 'address': op['address'], 'time': op['time']} for op in selected if isinstance(op.get('address'), str) and type(op.get('time')) is int)
        elif row['kind'] in ('ghidra', 'disassembly') and isinstance(data, dict):
            ins = data.get('instructions', [])
            item['data'] = {'instructions': [{k: v for k, v in i.items() if k != 'raw_pcode'} for i in ins[:instruction_limit]], 'verification': data.get('verification'), 'decode_complete': data.get('decode_complete')}
            item['selection'] = {'total': len(ins), 'truncated': len(ins) > instruction_limit}
            if row['kind'] == 'ghidra':
                # Do not present paths through omitted instructions as complete.
                visible = { _address(i.get('address')) for i in ins[:instruction_limit] }
                cfg = instruction_cfg(data)
                cfg['edges'] = [e for e in cfg['edges'] if _address(e['from']) in visible]
                cfg['reachable_addresses'] = [a for a in cfg['reachable_addresses'] if _address(a) in visible]
                cfg['unresolved_addresses'] = [a for a in cfg['unresolved_addresses'] if _address(a) in visible]
                cfg['tail_call_hypotheses'] = [h for h in cfg['tail_call_hypotheses'] if _address(h['from']) in visible]
                cfg['truncated'] = len(ins) > instruction_limit
                item['data']['control_flow'] = cfg
        elif row['kind'] == 'metadata':
            item['data'] = data
        elif row['kind'] == 'native_dossier' and isinstance(data, dict):
            item['data'] = {k: data.get(k) for k in ('declared_type', 'fields', 'scope', 'identity_status', 'range_boundary_status')}
            usages = data.get('usages', {})
            if not isinstance(usages, dict):
                if ident in selections: raise ValueError('native dossier usages are not a keyed object')
                usages = {}
            selected = {}
            for slot in selections.get(ident, []):
                if slot not in usages: raise ValueError('selected usage slot is absent from the observation')
                selected[slot] = usages[slot]
                manifest_usages.append({'id': ident, 'slot': slot})
            item['data']['usages'] = selected
            item['selection'] = {'usage_total': len(usages), 'usage_selected': len(selected),
                                 'usage_selection': 'explicit_slot_keys',
                                 'notice': 'Dossier annotations and method association are unverified; selected slots do not prove use by this method.'}
        else:
            item['data'] = None; item['selection'] = {'status': 'omitted_unsupported_kind'}
        observations.append(item)
    method_indices = [int(entity_id.rsplit(':', 1)[1])] if entity_id.startswith('metadata:method:') and entity_id.rsplit(':', 1)[1].isdigit() else []
    return {'entity_id': entity_id, 'observations': observations, 'relations': relations,
            'manifest': {'observation_ids': [i['id'] for i in observations if i.get('data') is not None], 'relation_ids': relation_ids, 'method_indices': method_indices, 'pcode_operations': manifest_ops, 'usage_entries': manifest_usages},
            'notice': 'Explicit selection is not complete evidence; candidate mappings, P-code and boundaries are unverified. Truncated content and omitted observations are not included in full.'}
