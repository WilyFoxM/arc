"""Index direct AArch64 call sites in unverified native slices."""
import json
from collections import Counter

from ..core import Observation, Relation, Snapshot
from ..core.sqlite import SQLiteEvidenceWriter


def direct_call_target(address, code):
    """Decode the PC-relative BL immediate from one little-endian AArch64 word."""
    if len(code) != 4:
        raise ValueError('AArch64 instructions must contain four bytes')
    word = int.from_bytes(code, 'little')
    if word & 0xfc000000 != 0x94000000:
        return None
    immediate = word & 0x03ffffff
    if immediate & 0x02000000:
        immediate -= 0x04000000
    return address + immediate * 4


def index_elf_calls(db, slices_snapshot, batch_size=100):
    if type(batch_size) is not int or not 1 <= batch_size <= 1000:
        raise ValueError('invalid batch size')
    row = db.execute("select options from snapshots where id=? and source='elf-native-slices'", (slices_snapshot,)).fetchone()
    if row is None:
        raise ValueError('unknown ELF slice snapshot')
    options = json.loads(row['options']); binary = options['binary_sha256']; native = options['native_snapshot_id']
    writer = SQLiteEvidenceWriter(db)
    notice = ('A direct BL target is a candidate address, not proof of reachable execution, '
              'function boundaries, method identity, semantic behavior or complete calls. Indirect calls and tail branches are unresolved.')
    sid = writer.snapshot(Snapshot('elf-slice-calls', None, options={'slices_snapshot_id': slices_snapshot,
        'native_snapshot_id': native, 'binary_sha256': binary, 'rule_version': 1}, limitations=[notice]))
    db.commit()
    targets = {r[0] for r in db.execute("select distinct target_id from relations where snapshot_id=? and kind='candidate_native_address'", (native,))}
    done = {int(r[0].removeprefix('body:')) for r in db.execute("select location from observations where snapshot_id=? and kind='elf_slice_calls'", (sid,))}
    ids = [r[0] for r in db.execute("select id from observations where snapshot_id=? and kind='native_body' order by id", (slices_snapshot,))]
    if not targets or not ids:
        raise ValueError('candidate targets or native slices are missing')
    totals = Counter()
    for body_id in ids:
        if body_id in done:
            totals['already_indexed'] += 1
            continue
        row = db.execute('select entity_id,data from observations where id=?', (body_id,)).fetchone()
        body = json.loads(row['data'])
        if body.get('binary_sha256') != binary or body.get('native_snapshot_id') != native or body.get('architecture') != 'aarch64':
            raise ValueError('slice provenance does not match snapshot')
        calls = []
        for ins in body['instructions']:
            address = int(ins['address'], 0); code = bytes.fromhex(ins['bytes'])
            target = direct_call_target(address, code)
            if target is None:
                continue
            entity = 'native-address:' + binary + ':elf_va:' + hex(target)
            matched = entity in targets
            call = {'address': hex(address), 'bytes': code.hex(), 'target': hex(target),
                    'candidate_target_entity_id': entity if matched else None}
            calls.append(call)
            if matched:
                writer.relation(Relation(sid, row['entity_id'], entity, 'candidate_native_call', {
                    'body_observation_id': body_id, 'binary_sha256': binary, 'native_snapshot_id': native,
                    'site': hex(address), 'bytes': code.hex(), 'identity_status': 'unverified'}, hex(address)))
                totals['linked_calls'] += 1
            else:
                totals['unresolved_calls'] += 1
        writer.observation(Observation(sid, row['entity_id'], 'elf_slice_calls', {
            'body_observation_id': body_id, 'calls': calls, 'notice': notice}, 'body:' + str(body_id)))
        totals['indexed'] += 1
        if totals['indexed'] % batch_size == 0:
            db.commit()
            if totals['indexed'] % 5000 == 0:
                print(json.dumps({'snapshot_id': sid, 'counts': dict(totals)}), flush=True)
    db.commit()
    covered,direct=db.execute("select count(*),coalesce(sum(json_array_length(data,'$.calls')),0) from observations where snapshot_id=? and kind='elf_slice_calls'",(sid,)).fetchone()
    linked=db.execute("select count(*) from relations where snapshot_id=? and kind='candidate_native_call'",(sid,)).fetchone()[0]
    summary={'total_slices':len(ids),'indexed_slices':covered,'direct_calls':direct,'linked_calls':linked,
             'unresolved_calls':direct-linked,'notice':notice}
    last=db.execute("select data from observations where snapshot_id=? and kind='elf_slice_calls_summary' order by id desc limit 1",(sid,)).fetchone()
    if not last or json.loads(last['data'])!=summary:
        writer.observation(Observation(sid,None,'elf_slice_calls_summary',summary,'summary'))
        db.commit()
    return {'snapshot_id': sid, 'total_slices': len(ids), 'counts': dict(totals), 'notice': notice}
