"""Adapter from Core evidence records to the existing SQLite workspace schema."""
import json
from .. import store
from .model import Claim, Entity, Observation, Relation, Snapshot


class SQLiteEvidenceWriter:
    """Use a caller-owned connection and transaction; does not initialize or commit a workspace."""
    def __init__(self, connection):
        self.connection = connection

    def native_binary_hashes(self):
        rows = self.connection.execute("SELECT source,input_sha256,options FROM snapshots WHERE source IN ('ghidra','capstone')")
        for row in rows:
            value = row['input_sha256'] if row['source'] == 'capstone' else json.loads(row['options']).get('executable_sha256')
            if value:
                yield value

    def snapshot(self, record: Snapshot) -> str:
        return store.snapshot(self.connection, record.source, record.path, version=record.version,
                              options=dict(record.options), limitations=list(record.limitations), status=record.status,
                              input_sha256=record.input_sha256)

    def has_snapshot_data(self, snapshot_id: str) -> bool:
        return store.already(self.connection, snapshot_id)

    def entity(self, record: Entity) -> None:
        store.entity(self.connection, record.id, record.name, record.kind, dict(record.metadata))

    def observation(self, record: Observation) -> None:
        store.observation(self.connection, record.snapshot_id, record.entity_id, record.kind, record.data, record.location)

    def relation(self, record: Relation) -> None:
        store.relation(self.connection, record.snapshot_id, record.source_id, record.target_id,
                       record.kind, dict(record.data), record.location)

    def claim(self, record: Claim) -> bool:
        source = self.connection.execute('SELECT entity_id FROM observations WHERE id=?', (record.observation_id,)).fetchone()
        if source is None or source['entity_id'] != record.entity_id:
            raise ValueError('claim source observation must belong to its entity')
        fields = (record.id, record.entity_id, record.observation_id, record.property, record.location_space,
                  record.location, record.binary_sha256, store.dumps(record.value), store.dumps(dict(record.basis)), record.rule)
        existing = self.connection.execute('SELECT * FROM claims WHERE id=?', (record.id,)).fetchone()
        if existing is not None:
            if tuple(existing) != fields: raise ValueError('claim ID collision or changed immutable claim')
            return False
        self.connection.execute('INSERT INTO claims VALUES (?,?,?,?,?,?,?,?,?,?)', fields)
        return True

class SQLiteEvidenceReader:
    """Bounded read views over existing workspaces, including source snapshot provenance."""
    def __init__(self, connection):
        self.connection = connection

    @staticmethod
    def _page(rows, offset, limit):
        values = [dict(row) for row in rows[:limit]]
        for row in values:
            for key in ('data', 'metadata', 'options', 'limitations'):
                if key in row:
                    row[key] = json.loads(row[key])
        return {'items': values, 'offset': offset,
                'next_offset': offset + limit if len(rows) > limit else None,
                'truncated': len(rows) > limit}

    @staticmethod
    def _bounds(offset, limit):
        if type(offset) is not int or type(limit) is not int or offset < 0 or not 1 <= limit <= 100:
            raise ValueError('offset must be non-negative and limit 1..100')

    def entity(self, entity_id):
        row = self.connection.execute('SELECT * FROM entities WHERE id=?', (entity_id,)).fetchone()
        if row is None:
            return None
        result = dict(row)
        return store.normalized_entity(result)

    def observation(self, observation_id):
        row = self.connection.execute('''SELECT o.*, s.source, s.version, s.input_path, s.input_sha256,
            s.options, s.status, s.limitations FROM observations o JOIN snapshots s ON s.id=o.snapshot_id
            WHERE o.id=?''', (observation_id,)).fetchone()
        return self._page([row], 0, 1)['items'][0] if row is not None else None

    def observations(self, entity_id, offset=0, limit=50):
        self._bounds(offset, limit)
        rows = self.connection.execute('''SELECT o.*, s.source, s.version, s.input_path, s.input_sha256,
            s.options, s.status, s.limitations FROM observations o JOIN snapshots s ON s.id=o.snapshot_id
            WHERE o.entity_id=? ORDER BY o.id LIMIT ? OFFSET ?''', (entity_id, limit + 1, offset)).fetchall()
        return self._page(rows, offset, limit)

    def relations(self, entity_id, direction='out', offset=0, limit=50):
        self._bounds(offset, limit)
        if direction not in ('in', 'out'):
            raise ValueError('direction must be in or out')
        column = 'source_id' if direction == 'out' else 'target_id'
        rows = self.connection.execute(f'''SELECT r.*, s.source, s.version, s.input_path, s.input_sha256,
            s.options, s.status, s.limitations FROM relations r JOIN snapshots s ON s.id=r.snapshot_id
            WHERE r.{column}=? ORDER BY r.id LIMIT ? OFFSET ?''', (entity_id, limit + 1, offset)).fetchall()
        return self._page(rows, offset, limit)

    def claims(self, entity_id, property, location_space, location, binary_sha256, limit=100):
        self._bounds(0, limit)
        rows = self.connection.execute('''SELECT c.*, o.snapshot_id, s.source, s.version, s.input_sha256,
            s.options, s.status, s.limitations FROM claims c JOIN observations o ON o.id=c.observation_id
            JOIN snapshots s ON s.id=o.snapshot_id WHERE c.entity_id=? AND c.property=? AND c.location_space=?
            AND c.location=? AND c.binary_sha256=? ORDER BY c.id LIMIT ?''',
            (entity_id, property, location_space, location, binary_sha256, limit + 1)).fetchall()
        page=self._page(rows, 0, limit)
        for item in page['items']:
            item['value']=json.loads(item['value']); item['basis']=json.loads(item['basis'])
        return page

    def call_claims(self, entity_id, binary_sha256, offset=0, limit=50):
        self._bounds(offset, limit)
        rows=self.connection.execute('''SELECT c.*, o.snapshot_id, s.source, s.version
            FROM claims c JOIN observations o ON o.id=c.observation_id
            JOIN snapshots s ON s.id=o.snapshot_id WHERE c.entity_id=? AND c.property='call.site'
            AND c.binary_sha256=? ORDER BY c.id LIMIT ? OFFSET ?''',
            (entity_id,binary_sha256,limit+1,offset)).fetchall()
        page=self._page(rows,offset,limit)
        for item in page['items']:
            item['value']=json.loads(item['value']); item['basis']=json.loads(item['basis'])
        return page

    def call_claim(self, claim_id):
        row=self.connection.execute("SELECT c.*, o.snapshot_id, s.source, s.version "
            "FROM claims c JOIN observations o ON o.id=c.observation_id "
            "JOIN snapshots s ON s.id=o.snapshot_id WHERE c.id=? AND c.property=?",
            (claim_id,'call.site')).fetchone()
        if row is None: return None
        value=dict(row); value['value']=json.loads(value['value']); value['basis']=json.loads(value['basis'])
        return value

    def call_associations(self, entity_id, binary_sha256, offset=0, limit=50):
        self._bounds(offset, limit)
        rows=self.connection.execute("SELECT c.* FROM claims c WHERE c.entity_id=? AND c.property=? "
            "AND c.binary_sha256=? ORDER BY c.id LIMIT ? OFFSET ?",
            (entity_id,'call.association',binary_sha256,limit+1,offset)).fetchall()
        page=self._page(rows,offset,limit)
        for item in page['items']:
            item['value']=json.loads(item['value']); item['basis']=json.loads(item['basis'])
        return page

    def filtered_call_context(self, entity_id, binary_sha256, callee, native_target,
                              source_offset=0, native_offset=0, association_offset=0, limit=10):
        for offset in (source_offset,native_offset,association_offset): self._bounds(offset,limit)
        claims="""SELECT c.*, o.snapshot_id, s.source, s.version,
                    json_extract(s.options,'$.artifact_role') AS source_role,
                    json_extract(s.options,'$.label') AS source_label
                  FROM claims c JOIN observations o ON o.id=c.observation_id
                  JOIN snapshots s ON s.id=o.snapshot_id
                  WHERE c.entity_id=? AND c.binary_sha256=? AND c.property='call.site' """
        source=self.connection.execute(claims+"AND json_extract(c.value,'$.form')='lexical_csharp' "
            "AND json_extract(c.value,'$.target.name')=? ORDER BY c.id LIMIT ? OFFSET ?",
            (entity_id,binary_sha256,callee,limit+1,source_offset)).fetchall()
        native=self.connection.execute(claims+"AND json_extract(c.value,'$.form')='native_direct_bl' "
            "AND json_extract(c.value,'$.target.address')=? ORDER BY c.id LIMIT ? OFFSET ?",
            (entity_id,binary_sha256,native_target,limit+1,native_offset)).fetchall()
        links=self.connection.execute("SELECT c.* FROM claims c WHERE c.entity_id=? AND c.binary_sha256=? "
            "AND c.property='call.association' AND json_extract(c.value,'$.source_target.name')=? "
            "AND json_extract(c.value,'$.native_target.address')=? ORDER BY c.id LIMIT ? OFFSET ?",
            (entity_id,binary_sha256,callee,native_target,limit+1,association_offset)).fetchall()
        pages={}
        for name,rows,offset in (('source',source,source_offset),('native',native,native_offset),('associations',links,association_offset)):
            page=self._page(rows,offset,limit)
            for item in page['items']:
                item['value']=json.loads(item['value']); item['basis']=json.loads(item['basis'])
            pages[name]=page
        return pages
