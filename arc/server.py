"""Read-only MCP access to a persisted workspace and its evidence."""
import json
import re
from contextlib import closing
from mcp.server.fastmcp import FastMCP
from .store import connect, query, rows, normalized_entity
from .evidence import validate_references, validate_response_format, assess_agent_result
from .analysis import instruction_cfg, method_packet
from .core.sqlite import SQLiteEvidenceReader
from .merge import compare_native_instructions, compare_native_instruction_page, inspect_instruction_claims, call_sites, trace_call_result, explore_call_result, trace_memory_chain, compare_call_sites


def unpack(row, *columns):
    row=dict(row)
    for key in columns:
        if row.get(key) is not None:
            try: row[key]=json.loads(row[key])
            except (TypeError,ValueError): pass
    return row


def evidence_status(row, data=None):
    """Decorate responses without changing the stored observation."""
    source = row.get('source')
    row['location_space'] = ('ghidra' if source == 'ghidra' else
                             'elf_va' if source in ('capstone', 'native-dossier') else
                             'source_defined')
    if row.get('kind') in ('ghidra', 'ghidra_unverified', 'ghidra_high_pcode'):
        verification = row.get('verification')
        if verification is None and isinstance(data, dict):
            verification = data.get('verification')
        row['verification'] = verification if verification is not None else {
            'address_mapping_status': 'unverified_legacy_import',
            'byte_match_status': 'not_checked',
        }
        if row.get('kind') == 'ghidra_high_pcode':
            row['verification'] = {**row['verification'],
                                   'scope':'exported_instruction_bytes_only',
                                   'pcode_semantics':'not_independently_verified'}
    elif source == 'ghidra' and row.get('kind') == 'symbol':
        row['verification'] = {'address_mapping_status': 'unverified_symbol',
                               'byte_match_status': 'not_checked'}
    return row


def available_parts(data):
    parts = ['summary', 'full']
    if not isinstance(data, dict):
        return parts
    if 'instructions' in data or isinstance(data.get('slice'), dict) and 'assembly' in data['slice']:
        parts.append('instructions')
    if 'decompiled' in data or 'decompile_error' in data:
        parts.append('decompiled')
    if 'fields' in data:
        parts.append('layout')
    if 'usages' in data or 'constants' in data:
        parts.append('usages')
    return parts


def serve(path):
    with closing(connect(path,readonly=True)) as c: c.execute('SELECT count(*) FROM snapshots').fetchone()
    app=FastMCP('ARC')
    def run(sql,args=()):
        with closing(connect(path,readonly=True)) as db: return rows(db.execute(sql,args))

    @app.tool()
    def search_functions(text: str, limit: int=50) -> dict:
        """Search display names, IDs and Ghidra function names, preserving alias evidence."""
        if not 1<=limit<=200: raise ValueError('limit must be 1..200')
        pattern='%'+text+'%'
        matches=run("""SELECT e.*, NULL AS alias, NULL AS alias_observation_id, NULL AS alias_mapping_status FROM entities e
                   WHERE e.name LIKE ? OR e.id LIKE ?
                   UNION ALL
                   SELECT e.*, json_extract(o.data,'$.name') AS alias, o.id AS alias_observation_id, COALESCE(json_extract(o.data,'$.verification.address_mapping_status'),'unverified_legacy_import') AS alias_mapping_status
                   FROM observations o JOIN entities e ON e.id=o.entity_id
                   WHERE o.kind='ghidra' AND json_extract(o.data,'$.name') LIKE ?
                   ORDER BY name LIMIT ?""",(pattern,pattern,pattern,limit+1))
        return {'entities':[normalized_entity(x) for x in matches[:limit]],'truncated':len(matches)>limit}

    @app.tool()
    def function_context(entity_id: str, limit: int=100) -> dict:
        """Return compact evidence inventory and candidate associations; use get_observations for content."""
        if not 1<=limit<=500: raise ValueError('limit must be 1..500')
        entities=run('SELECT * FROM entities WHERE id=?',(entity_id,))
        if not entities: return {'error':'unknown entity','entity_id':entity_id}
        links=run("""SELECT r.*,s.source,s.input_sha256 FROM relations r JOIN snapshots s ON s.id=r.snapshot_id
            WHERE r.kind='candidate_address' AND (r.source_id=? OR r.target_id=?) ORDER BY r.id LIMIT ?""",(entity_id,entity_id,limit+1))
        truncated_links=len(links)>limit; links=links[:limit]
        ids=[entity_id]+[r['target_id'] if r['source_id']==entity_id else r['source_id'] for r in links]
        placeholders=','.join('?'*len(ids))
        obs=run(f"""SELECT o.id,o.entity_id,o.kind,o.location,o.snapshot_id,s.source,s.version,s.input_sha256,s.status,
            CASE WHEN o.kind IN ('ghidra','ghidra_high_pcode') THEN json_extract(o.data,'$.verification') END AS verification,
            CASE WHEN o.kind='disassembly' THEN json_extract(o.data,'$.decode_complete') END AS decode_complete,
            CASE WHEN s.source='ilspy' THEN json_extract(s.options,'$.artifact_role') END AS artifact_role,
            CASE WHEN s.source='ilspy' THEN json_extract(s.options,'$.derived_from') END AS derived_from,
            CASE WHEN s.source='ilspy' THEN json_extract(s.options,'$.attribution_status') END AS attribution_status,
            CASE WHEN s.source='native-dossier' THEN json_extract(o.data,'$.identity_status') END AS identity_status
            FROM observations o JOIN snapshots s ON s.id=o.snapshot_id WHERE o.entity_id IN ({placeholders}) ORDER BY o.id LIMIT ?""",(*ids,limit+1))
        truncated=len(obs)>limit
        obs=[evidence_status(unpack(x,'verification','derived_from')) for x in obs[:limit]]
        return {'entity':normalized_entity(entities[0]),'observations':obs,'candidate_links':[unpack(x,'data') for x in links],
                'truncated':truncated or truncated_links,'source_coverage':{source:('observed' if any(o['source']==source for o in obs) else ('unknown_truncated' if truncated or truncated_links else 'not_observed')) for source in ('metadata','ghidra','capstone','rewind','csharp-source','ilspy','native-dossier')},
                'notice':'Candidate links do not confirm identity. Legacy Ghidra mappings have not been byte-verified. Observations and source coverage do not prove completeness or semantic correctness.'}

    @app.tool()
    def get_observations(ids: list[int], part: str='summary') -> dict:
        """Fetch up to 20 evidence IDs. part: summary, instructions, decompiled, layout, usages, or full."""
        if not 1<=len(ids)<=20 or part not in ('summary','instructions','decompiled','layout','usages','full'): raise ValueError('invalid IDs or part')
        placeholders=','.join('?'*len(ids))
        found=run(f'''SELECT o.*,s.source,s.version,s.input_path,s.input_sha256,s.options,s.status,s.limitations
            FROM observations o JOIN snapshots s ON s.id=o.snapshot_id WHERE o.id IN ({placeholders}) ORDER BY o.id''',ids)
        output=[]
        for row in found:
            row=unpack(row,'data','options','limitations'); data=row['data']
            row=evidence_status(row, data)
            row['available_parts']=available_parts(data)
            row['part_status']='available' if part in row['available_parts'] else 'unsupported'
            if row['part_status']=='unsupported':
                row['data']=None
            elif isinstance(data,dict) and part!='full':
                if part=='instructions':
                    if 'instructions' in data:
                        row['data']={'instructions':data['instructions'],'verification':row.get('verification'),'decode_complete':data.get('decode_complete'),'undecoded_ranges':data.get('undecoded_ranges')}
                    else:
                        row['data']={'assembly_text':data['slice']['assembly'],'scope':data.get('scope'),'identity_status':data.get('identity_status')}
                elif part=='layout': row['data']={'declared_type':data.get('declared_type'),'fields':data.get('fields',[]),'scope':data.get('scope'),'identity_status':data.get('identity_status')}
                elif part=='usages': row['data']={'usages':data.get('usages',{}),'constants':data.get('constants',{}),'scope':data.get('scope'),'identity_status':data.get('identity_status')}
                elif part=='decompiled': row['data']={'decompiled':data.get('decompiled'),'decompile_error':data.get('decompile_error'),'verification':row.get('verification')}
                else: row['data']={k:v for k,v in data.items() if k not in ('instructions','decompiled','assembly','fields','slice','usages','constants','operations','blocks','source','calls','diagnostics','stdout','stderr')}
            elif part!='full' and isinstance(data,str): row['data']={'available_characters':len(data),'hint':'use part=full'}
            output.append(row)
        return {'observations':output,'missing_ids':sorted(set(ids)-{o['id'] for o in output}),'notice':'Attribution and candidate associations must be checked independently.'}

    @app.tool()
    def get_observation_page(id: int, part: str, offset: int=0, limit: int=100,
                             address_start: str='', address_end: str='') -> dict:
        """Read one evidence item in pages: full/decompiled by characters, instructions by items.

        Address filters are optional hex strings in the observation's location_space, with
        inclusive start and exclusive end; they apply only to instructions. next_offset is
        an offset in the filtered result. For full, concatenate text pages and decode JSON
        when format is json; string observations have format text.
        """
        if part not in ('full','decompiled','instructions') or offset < 0:
            raise ValueError('invalid part or offset')
        max_limit = 100 if part == 'instructions' else 16000
        if not 1 <= limit <= max_limit:
            raise ValueError(f'limit must be 1..{max_limit} for {part}')
        if part != 'instructions' and (address_start or address_end):
            raise ValueError('address filters apply only to instructions')
        def parse_address(value):
            if not re.fullmatch(r'(?:0[xX])?[0-9a-fA-F]+',value):
                raise ValueError('address must be hexadecimal')
            return int(value,16)
        start=parse_address(address_start) if address_start else None
        end=parse_address(address_end) if address_end else None
        if start is not None and end is not None and start >= end:
            raise ValueError('address_start must be less than address_end')
        found=run('''SELECT o.*,s.source,s.version,s.input_path,s.input_sha256,s.options,s.status,s.limitations
            FROM observations o JOIN snapshots s ON s.id=o.snapshot_id WHERE o.id=?''',(id,))
        if not found:
            return {'error':'unknown observation','id':id}
        row=unpack(found[0],'data','options','limitations'); data=row.pop('data')
        row=evidence_status(row,data); row['available_parts']=available_parts(data)
        if part not in row['available_parts']:
            return {'observation':row,'part':part,'part_status':'unsupported'}
        if part == 'instructions':
            if 'instructions' in data:
                values=data['instructions']; content_type='instructions'
            else:
                values=data['slice']['assembly']; content_type='assembly_text'
            if start is not None or end is not None:
                def address(item):
                    if isinstance(item,dict): raw=item.get('address','')
                    elif isinstance(item,str): raw=item.split(':',1)[0].strip()
                    else: raise ValueError('instruction has no address for filtering')
                    return parse_address(raw)
                values=[item for item in values if (start is None or address(item)>=start) and (end is None or address(item)<end)]
            unit='items'; fmt=content_type
        elif part == 'decompiled':
            values=data.get('decompiled')
            if values is None:
                return {'observation':row,'part':part,'part_status':'unavailable', 'decompile_error':data.get('decompile_error')}
            unit='characters'; fmt='text'
        else:
            values=data if isinstance(data,str) else json.dumps(data,ensure_ascii=False,sort_keys=True,separators=(',',':'))
            unit='characters'; fmt='text' if isinstance(data,str) else 'json'
        total=len(values)
        if offset>total: raise ValueError('offset exceeds result length')
        end_offset=min(offset+limit,total)
        return {'observation':row,'part':part,'part_status':'available','format':fmt,'unit':unit,
                'offset':offset,'total':total,'content':values[offset:end_offset],
                'next_offset':end_offset if end_offset<total else None,'truncated':end_offset<total,
                'address_start':address_start or None,'address_end':address_end or None}

    @app.tool()
    def ghidra_pcode(observation_id: int, section: str='operations', opcode: str='',
                     address: str='', varnode_id: int=-1, offset: int=0, limit: int=50,
                     anchor_verified: bool | None=None) -> dict:
        """Query Ghidra High P-code operations or CFG blocks from one observation.

        Operation address is in Ghidra space. Varnode IDs are local to this observation.
        Filtering by varnode ID returns defining and consuming operations. Only exported
        instruction bytes were checked; an operation may be anchored outside that set.
        """
        if section not in ('operations','blocks') or offset<0 or not 1<=limit<=100 or varnode_id < -1:
            raise ValueError('invalid section, offset or limit')
        if section=='blocks' and (opcode or address or varnode_id!=-1 or anchor_verified is not None):
            raise ValueError('filters apply only to operations')
        found=run('''SELECT o.id,o.entity_id,o.kind,o.location,o.data,o.snapshot_id,
            s.source,s.version,s.input_sha256,s.options,s.status,s.limitations
            FROM observations o JOIN snapshots s ON s.id=o.snapshot_id WHERE o.id=?''',(observation_id,))
        if not found: return {'error':'unknown observation','id':observation_id}
        row=unpack(found[0],'data','options','limitations'); data=row.pop('data')
        if row['source']!='ghidra' or row['kind']!='ghidra_high_pcode' or not isinstance(data,dict):
            raise ValueError('requires a Ghidra High P-code observation')
        values=data.get(section,[])
        if section=='operations':
            if address:
                if not re.fullmatch(r'(?:0[xX])?[0-9a-fA-F]+',address): raise ValueError('address must be hexadecimal')
                wanted=int(address,16)
                values=[op for op in values if int(op['address'],16)==wanted]
            if opcode: values=[op for op in values if op.get('opcode')==opcode.upper()]
            if anchor_verified is not None:
                values=[op for op in values if op.get('anchor_in_verified_instructions') is anchor_verified]
            if varnode_id!=-1:
                values=[op for op in values if (op.get('output') or {}).get('id')==varnode_id or any((v or {}).get('id')==varnode_id for v in op.get('inputs',[]))]
        total=len(values)
        if offset>total: raise ValueError('offset exceeds result length')
        next_offset=min(offset+limit,total)
        return {'source':evidence_status(row,data),'section':section,'items':values[offset:next_offset],
                'total':total,'next_offset':next_offset if next_offset<total else None,
                'coverage':{'verified_instruction_count':data.get('verified_instruction_count'),
                            'operations_outside_verified_instructions':data.get('outside_verified_instructions')},
                'notice':'Ghidra analysis is an interpretation. Byte verification covers exported instructions only; transformed operations, boundaries, types and control flow can be wrong.'}

    @app.tool()
    def method_evidence_packet(entity_id: str, observation_ids: list[int], relation_ids: list[int],
                               instruction_limit: int=200, operation_limit: int=100,
                               usage_selections: list[dict] | None=None) -> dict:
        """Build bounded, provenance-bearing evidence from explicit IDs and return its reference manifest."""
        with closing(connect(path,readonly=True)) as db:
            return method_packet(db,entity_id,observation_ids,relation_ids,instruction_limit,operation_limit,usage_selections)

    @app.tool()
    def search_dossier_usages(observation_id: int, slot: str='', text: str='', offset: int=0, limit: int=20) -> dict:
        """Find dossier usage keys by exact slot or case-insensitive value text; results are annotations, not verified uses."""
        if (not slot and not text) or len(slot)>128 or len(text)>256 or offset<0 or not 1<=limit<=100:
            raise ValueError('supply slot or text; offset must be non-negative and limit 1..100')
        found=run('''SELECT o.*,s.source,s.version,s.input_sha256,s.options,s.limitations
            FROM observations o JOIN snapshots s ON s.id=o.snapshot_id WHERE o.id=?''',(observation_id,))
        if not found: return {'error':'unknown observation','id':observation_id}
        row=unpack(found[0],'data','options','limitations'); data=row.pop('data')
        if row['kind']!='native_dossier' or not isinstance(data,dict) or not isinstance(data.get('usages',{}),dict):
            raise ValueError('requires a native dossier with keyed usages')
        usages=data.get('usages',{})
        matches=[{'id':observation_id,'slot':key,'usage':value} for key,value in sorted(usages.items())
                 if (not slot or key==slot) and (not text or text.casefold() in str(value.get('value','') if isinstance(value,dict) else value).casefold())]
        if offset>len(matches): raise ValueError('offset exceeds result length')
        end=min(offset+limit,len(matches))
        return {'source':evidence_status(row,data),'items':matches[offset:end], 'total':len(matches),
                'next_offset':end if end<len(matches) else None,
                'notice':'Dossier annotations, binary identity, method association and runtime interpretation remain unverified.'}

    @app.tool()
    def call_site_inventory(observation_id: int, callee: str='', target: str='', offset: int=0, limit: int=25) -> dict:
        """List lexical C# calls or direct Capstone BL sites for one observation."""
        with closing(connect(path,readonly=True)) as db:
            return call_sites(SQLiteEvidenceReader(db),observation_id,callee,target,offset,limit)

    @app.tool()
    def trace_native_call_result(observation_id: int, call_address: str, max_instructions: int=128, branch_choices: dict[str, str] | None=None) -> dict:
        """Trace an AArch64 call result along selected conditional branch edges."""
        with closing(connect(path,readonly=True)) as db:
            return trace_call_result(SQLiteEvidenceReader(db),observation_id,call_address,max_instructions,branch_choices)

    @app.tool()
    def explore_native_call_result(observation_id: int, call_address: str, target_call_address: str='',
                                   max_paths: int=8, max_runs: int=64, max_instructions: int=128) -> dict:
        """Explore bounded conditional paths; each returned choice set can reproduce a full trace."""
        with closing(connect(path,readonly=True)) as db:
            return explore_call_result(SQLiteEvidenceReader(db),observation_id,call_address,target_call_address,
                                       max_paths,max_runs,max_instructions)

    @app.tool()
    def trace_native_memory_chain(observation_id: int, load_address: str, max_instructions: int=64, branch_choices: dict[str, str] | None=None) -> dict:
        """Trace 64-bit loads on an explicitly selected conditional path."""
        with closing(connect(path,readonly=True)) as db:
            return trace_memory_chain(SQLiteEvidenceReader(db),observation_id,load_address,max_instructions,branch_choices)

    @app.tool()
    def compare_source_native_call_sites(source_observation_ids: list[int], native_observation_id: int,
                                         callee: str, native_target: str) -> dict:
        """Compare explicitly associated lexical C# and native direct BL site counts."""
        with closing(connect(path,readonly=True)) as db:
            return compare_call_sites(SQLiteEvidenceReader(db),source_observation_ids,native_observation_id,callee,native_target)

    @app.tool()
    def instruction_claims(entity_id: str, address: str, binary_sha256: str, limit: int=100) -> dict:
        """List indexed, source-attributed instruction-byte alternatives for one ELF VA and binary."""
        with closing(connect(path,readonly=True)) as db:
            return inspect_instruction_claims(SQLiteEvidenceReader(db),entity_id,address,binary_sha256,limit)

    @app.tool()
    def compare_native_evidence(entity_id: str, observation_ids: list[int], instruction_limit: int=256) -> dict:
        """Compare explicitly selected Ghidra and Capstone instruction bytes at normalized ELF VA."""
        with closing(connect(path,readonly=True)) as db:
            return compare_native_instructions(SQLiteEvidenceReader(db),entity_id,observation_ids,instruction_limit)

    @app.tool()
    def compare_native_evidence_page(entity_id: str, observation_ids: list[int], category: str='matches',
                                     offset: int=0, limit: int=50, instruction_limit: int=256) -> dict:
        """Page one pair: matches, mismatches, left_only, or right_only."""
        with closing(connect(path,readonly=True)) as db:
            return compare_native_instruction_page(SQLiteEvidenceReader(db),entity_id,observation_ids,category,offset,limit,instruction_limit)

    @app.tool()
    def instruction_control_flow(observation_id: int) -> dict:
        """Approximate instruction CFG and external branch hypotheses from a Ghidra observation."""
        found=run('''SELECT o.*,s.source,s.version,s.input_sha256,s.options,s.limitations
            FROM observations o JOIN snapshots s ON s.id=o.snapshot_id WHERE o.id=?''',(observation_id,))
        if not found: return {'error':'unknown observation','id':observation_id}
        row=unpack(found[0],'data','options','limitations'); data=row.pop('data')
        if row['kind']!='ghidra' or row['source']!='ghidra' or not isinstance(data,dict):
            raise ValueError('requires a Ghidra instruction observation')
        return {'source':evidence_status(row,data),'control_flow':instruction_cfg(data)}

    @app.tool()
    def assess_agent_response(entity_id: str, finish_reason: str, content: str, required_fields: list[str],
                              references: list[dict], packet_observation_ids: list[int], packet_relation_ids: list[int],
                              packet_method_indices: list[int], packet_pcode_operations: list[dict], assessments: dict,
                              packet_usage_entries: list[dict] | None=None) -> dict:
        """Evaluate format and references separately and include explicitly caller-reported review/test outcomes."""
        packet={'observation_ids':packet_observation_ids,'relation_ids':packet_relation_ids,
                'method_indices':packet_method_indices,'pcode_operations':packet_pcode_operations,
                'usage_entries':packet_usage_entries or []}
        with closing(connect(path,readonly=True)) as db:
            refs=validate_references(db,entity_id,references,packet)
        return assess_agent_result(validate_response_format(finish_reason,content,required_fields),refs,assessments)

    @app.tool()
    def validate_evidence_references(entity_id: str, references: list[dict],
                                     packet_observation_ids: list[int], packet_relation_ids: list[int],
                                     packet_method_indices: list[int], packet_pcode_operations: list[dict],
                                     packet_usage_entries: list[dict] | None=None) -> dict:
        """Check typed references against the selected entity and the actual packet manifest.

        Kinds: observation, relation, method_index use {kind,id}; pcode_operation uses
        {kind,id,address,time}, where id is the High P-code observation ID. The caller
        must pass IDs and P-code operation keys actually supplied to the agent. Candidate links remain candidates;
        this checks references, not truth or completeness of the associated claims.
        """
        packet={'observation_ids':packet_observation_ids,'relation_ids':packet_relation_ids,
                'method_indices':packet_method_indices,'pcode_operations':packet_pcode_operations,
                'usage_entries':packet_usage_entries or []}
        with closing(connect(path,readonly=True)) as db:
            return validate_references(db,entity_id,references,packet)

    @app.tool()
    def validate_agent_response_format(finish_reason: str, content: str, required_fields: list[str]) -> dict:
        """Check finish_reason, non-empty JSON object and caller-specified top-level fields only."""
        return validate_response_format(finish_reason,content,required_fields)

    @app.tool()
    def relations(entity_id: str, direction: str='out', kind: str='call', limit: int=100) -> dict:
        """List callers, callees, xrefs, or tail_call_hypothesis; hypothesis is not a confirmed call."""
        if direction not in ('in','out') or not 1<=limit<=500: raise ValueError('invalid direction or limit')
        col='source_id' if direction=='out' else 'target_id'; other='target_id' if direction=='out' else 'source_id'
        result=run(f"SELECT r.*,e.name AS related_name,s.source,s.input_sha256,json_extract(s.options,'$.verification') AS mapping_check FROM relations r JOIN entities e ON e.id=r.{other} JOIN snapshots s ON s.id=r.snapshot_id WHERE r.{col}=? AND r.kind=? ORDER BY r.id LIMIT ?", (entity_id,kind,limit+1))
        return {'relations':[dict(unpack(x,'data'), mapping_check=(x['mapping_check'] or 'unverified_legacy_import') if x['source']=='ghidra' else x['mapping_check']) for x in result[:limit]],'truncated':len(result)>limit,'notice':'Coverage and boundaries may be incomplete; legacy Ghidra mappings have not been byte-verified.'}

    @app.tool()
    def symbols(text: str='', limit: int=100) -> dict:
        """Find Ghidra symbols and their source observations."""
        if not 1<=limit<=500: raise ValueError('limit must be 1..500')
        result=run("SELECT o.*,s.source FROM observations o JOIN snapshots s ON s.id=o.snapshot_id WHERE o.kind='symbol' AND o.data LIKE ? LIMIT ?",('%'+text+'%',limit+1))
        return {'symbols':[evidence_status(unpack(x,'data')) for x in result[:limit]],'truncated':len(result)>limit}

    @app.tool()
    def sql_readonly(sql: str, max_rows: int=200) -> dict:
        """Query SQLite read-only; rows and execution time are bounded."""
        with closing(connect(path,readonly=True)) as db: return query(db,sql,max_rows)
    app.run(transport='stdio')
