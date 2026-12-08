"""Import user-supplied C# candidates with explicitly declared provenance."""
from ..core import EvidenceWriter, Observation, Snapshot
from ..store import digest
from .common import check_binary
from .rewind import source_evidence


def csharp(writer: EvidenceWriter, path, entity_id, method, binary, role='candidate', label='', start_line=None, end_line=None):
    if role not in ('candidate','corrected','reference','unknown'): raise ValueError('invalid source role')
    if not isinstance(label,str) or len(label)>256: raise ValueError('label must be at most 256 characters')
    text,parsed,source_hash,text_hash,selection=source_evidence(path,method,start_line,end_line)
    binary_sha=digest(binary); check_binary(writer,binary_sha)
    options={'entity_id':entity_id,'method':method,'binary_sha256':binary_sha,'artifact_role':role,
             'label':label,'attribution_status':'user_declared_unverified','extractor_version':2,
             'source_text_sha256':text_hash,'source_selection':selection}
    sid=writer.snapshot(Snapshot('csharp-source',path,options=options,input_sha256=source_hash,
        limitations=['Source role and method/entity/binary association are user declared and unverified.',
                     'Lexical call extraction does not establish symbol identity or completeness.',
                     'A corrected or reference label is not behavioral validation.']))
    if not writer.has_snapshot_data(sid):
        writer.observation(Observation(sid,entity_id,'csharp_source',{'source':text,**parsed},'method:'+method))
    return sid
