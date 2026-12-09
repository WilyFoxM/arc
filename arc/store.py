"""Persistent, append-only source snapshots and read-only agent queries."""
import hashlib
import json
import sqlite3
import re
from pathlib import Path

SCHEMA = '''
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS snapshots(id TEXT PRIMARY KEY, source TEXT NOT NULL, version TEXT, input_path TEXT, input_sha256 TEXT, options TEXT NOT NULL, status TEXT NOT NULL, limitations TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS entities(id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, metadata TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS entities_name ON entities(name);
CREATE TABLE IF NOT EXISTS observations(id INTEGER PRIMARY KEY, snapshot_id TEXT NOT NULL REFERENCES snapshots(id), entity_id TEXT REFERENCES entities(id), kind TEXT NOT NULL, location TEXT, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS observations_entity ON observations(entity_id,kind);
CREATE INDEX IF NOT EXISTS observations_snapshot ON observations(snapshot_id);
CREATE TABLE IF NOT EXISTS relations(id INTEGER PRIMARY KEY, snapshot_id TEXT NOT NULL REFERENCES snapshots(id), source_id TEXT NOT NULL REFERENCES entities(id), target_id TEXT NOT NULL REFERENCES entities(id), kind TEXT NOT NULL, location TEXT, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS relations_source ON relations(source_id,kind);
CREATE INDEX IF NOT EXISTS relations_target ON relations(target_id,kind);
CREATE INDEX IF NOT EXISTS relations_snapshot ON relations(snapshot_id);
CREATE TABLE IF NOT EXISTS claims(id TEXT PRIMARY KEY, entity_id TEXT NOT NULL REFERENCES entities(id), observation_id INTEGER NOT NULL REFERENCES observations(id), property TEXT NOT NULL, location_space TEXT NOT NULL, location TEXT NOT NULL, binary_sha256 TEXT NOT NULL, value TEXT NOT NULL, basis TEXT NOT NULL, rule TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS claims_lookup ON claims(entity_id,property,location_space,location,binary_sha256,id);
'''

def dumps(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'))

def digest(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1024*1024), b''): h.update(block)
    return h.hexdigest()

def connect(path, readonly=False):
    if readonly:
        c = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True, timeout=60)
        c.execute('PRAGMA query_only=ON')
    else:
        c = sqlite3.connect(path, timeout=600)
        c.executescript(SCHEMA)
    c.row_factory = sqlite3.Row
    return c

def snapshot_id(source, version='', sha=None, options=None, status='import_completed', limitations=None):
    return hashlib.sha256(dumps([source,version,sha,options or {},status,limitations or []]).encode()).hexdigest()

def snapshot(c, source, path, version='', options=None, limitations=None, status='import_completed', input_sha256=None):
    if input_sha256 is not None and (not isinstance(input_sha256,str) or not re.fullmatch(r'[0-9a-fA-F]{64}',input_sha256)):
        raise ValueError('input_sha256 must be a SHA-256 hex digest')
    sha = input_sha256.lower() if input_sha256 is not None else (digest(path) if path else None)
    opts = dumps(options or {})
    key = snapshot_id(source,version,sha,options,status,limitations)
    c.execute('INSERT OR IGNORE INTO snapshots VALUES (?,?,?,?,?,?,?,?)', (key,source,version,str(Path(path).resolve()) if path else None,sha,opts,status,dumps(limitations or [])))
    return key

def normalized_entity(value):
    """Expose legacy native addresses in their ID's ELF space without rewriting evidence."""
    value = dict(value)
    metadata = value.get('metadata') or {}
    if isinstance(metadata, str): metadata = json.loads(metadata)
    match = re.fullmatch(r'native:0x([0-9a-fA-F]+)', value.get('id', ''))
    if value.get('kind') == 'native_address' and match:
        metadata = {**metadata, 'address': hex(int(match.group(1), 16)), 'address_space': 'elf_va'}
    value['metadata'] = metadata
    return value


def entity(c, id, name, kind='function', metadata=None):
    c.execute('INSERT OR IGNORE INTO entities VALUES (?,?,?,?)',(id,name,kind,dumps(metadata or {})))

def observation(c, sid, eid, kind, data, location=None):
    c.execute('INSERT INTO observations(snapshot_id,entity_id,kind,location,data) VALUES (?,?,?,?,?)',(sid,eid,kind,location,dumps(data)))

def relation(c,sid,src,dst,kind,data=None,location=None):
    c.execute('INSERT INTO relations(snapshot_id,source_id,target_id,kind,location,data) VALUES (?,?,?,?,?,?)',(sid,src,dst,kind,location,dumps(data or {})))

def already(c, sid):
    return c.execute('SELECT 1 FROM observations WHERE snapshot_id=? UNION ALL SELECT 1 FROM relations WHERE snapshot_id=? LIMIT 1',(sid,sid)).fetchone() is not None

def rows(cursor): return [dict(r) for r in cursor]

def query(c, sql, max_rows=200):
    if not 1 <= max_rows <= 1000: raise ValueError('max_rows must be between 1 and 1000')
    # SQLite's JSON virtual tables perform internal schema authorization on first use.
    # Initialize only these built-ins with fixed inputs before installing the authorizer;
    # the caller's SQL remains subject to the same write/DDL restrictions.
    c.set_authorizer(lambda *_: sqlite3.SQLITE_OK)
    try:
        c.execute("SELECT value FROM json_each('[]')").fetchall()
        c.execute("SELECT value FROM json_tree('{}')").fetchall()
    finally:
        c.set_authorizer(None)
    denied = {sqlite3.SQLITE_INSERT,sqlite3.SQLITE_UPDATE,sqlite3.SQLITE_DELETE,sqlite3.SQLITE_ATTACH,sqlite3.SQLITE_DETACH,sqlite3.SQLITE_PRAGMA,sqlite3.SQLITE_ALTER_TABLE,sqlite3.SQLITE_DROP_TABLE,sqlite3.SQLITE_CREATE_TABLE,sqlite3.SQLITE_TRANSACTION}
    def auth(action, arg1, arg2, db, trigger):
        if action in denied or (action == sqlite3.SQLITE_FUNCTION and (arg2 or '').lower() in ('load_extension','writefile','readfile')): return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK
    c.set_authorizer(auth)
    steps = [0]
    def progress():
        steps[0] += 1
        return steps[0] > 10000
    c.set_progress_handler(progress, 1000)
    try:
        cur = c.execute(sql)
        if cur.description is None: raise ValueError('query must return rows')
        result = rows(cur.fetchmany(max_rows+1))
        return {'rows':result[:max_rows], 'truncated':len(result)>max_rows}
    finally:
        c.set_progress_handler(None,0); c.set_authorizer(None)
