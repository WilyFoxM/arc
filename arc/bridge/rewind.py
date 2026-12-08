"""Import Rewind C# as attributed source evidence and extract conservative lexical calls."""
import re
from pathlib import Path
from ..core import Observation, Snapshot, EvidenceWriter
from ..store import digest
from .common import check_binary

# This deliberately does not resolve C# symbols or infer control flow.
_TOKEN = re.compile(r'(?P<space>\s+)|(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)|(?P<string>@"(?:""|[^"])*"|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')|(?P<ident>@?[A-Za-z_][A-Za-z_0-9]*)|(?P<other>.)', re.DOTALL)
_EXCLUDED = {'if','while','for','foreach','switch','catch','using','lock','typeof','sizeof','nameof','checked','unchecked','default','new','return','throw','base','this'}


def _tokens(text):
    if '$"' in text or '$@"' in text or '@$"' in text or '"""' in text:
        raise ValueError('interpolated and raw strings are not supported by lexical call extraction')
    tokens=[]
    for match in _TOKEN.finditer(text):
        kind=match.lastgroup
        if kind not in ('space','comment'):
            tokens.append((match.group(),match.start(),match.end(),kind))
    return tokens


def _pairs(tokens):
    stack=[]; pairs={}; opening={'(':')','{':'}','[':']'}
    for i,(value,*_) in enumerate(tokens):
        if value in opening: stack.append((value,i))
        elif value in opening.values():
            if not stack or opening[stack[-1][0]] != value: raise ValueError('unbalanced source delimiters')
            _,start=stack.pop(); pairs[start]=i
    if stack: raise ValueError('unbalanced source delimiters')
    return pairs


def extract_calls(text, method):
    if not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*',method): raise ValueError('method must be a simple C# identifier')
    tokens=_tokens(text); pairs=_pairs(tokens); candidates=[]
    for i,tok in enumerate(tokens):
        if tok[0]!=method or i==0 or i+1>=len(tokens) or tokens[i+1][0]!='(': continue
        close=pairs[i+1]; after=close+1
        if after>=len(tokens) or tokens[after][0]!='{': continue
        # A declaration has a preceding return type or void, not a dot or statement boundary.
        if tokens[i-1][3]!='ident' or tokens[i-1][0] in _EXCLUDED: continue
        candidates.append((after,pairs[after]))
    if len(candidates)!=1: raise ValueError('method declaration must be unique and have a block body')
    begin,end=candidates[0]; calls=[]
    for i in range(begin+1,end):
        val,start,finish,kind=tokens[i]
        if kind!='ident' or val in _EXCLUDED or i+1>=end or tokens[i+1][0]!='(': continue
        if i and tokens[i-1][0]=='new': continue
        close=pairs[i+1]
        if close>=end: continue
        callee_start=i
        while callee_start>=2 and tokens[callee_start-1][0]=='.' and tokens[callee_start-2][3]=='ident': callee_start-=2
        args=[]; arg_start=i+2; j=arg_start
        while j<close:
            if tokens[j][0] in ('(','[','{'):
                j=pairs[j]+1; continue
            if tokens[j][0]==',':
                if arg_start<j: args.append({'text':text[tokens[arg_start][1]:tokens[j-1][2]],'span':[tokens[arg_start][1],tokens[j-1][2]]})
                arg_start=j+1
            j+=1
        if arg_start<close: args.append({'text':text[tokens[arg_start][1]:tokens[close-1][2]],'span':[tokens[arg_start][1],tokens[close-1][2]]})
        calls.append({'callee':text[tokens[callee_start][1]:finish], 'arguments':args,
                      'span':[tokens[callee_start][1],tokens[close][2]],'line':text.count('\n',0,start)+1,
                      'result_use':{'kind':'unknown'}})
    for call in calls:
        parents=[(other,index) for other in calls if other is not call for index,arg in enumerate(other['arguments'])
                 if arg['span'][0]<=call['span'][0] and call['span'][1]<=arg['span'][1]]
        if parents:
            parent,index=min(parents,key=lambda x:x[0]['span'][1]-x[0]['span'][0])
            call['result_use']={'kind':'argument_expression','call_span':parent['span'],'argument_index':index}
        else:
            prefix=text[max(text.rfind(';',0,call['span'][0]),text.rfind('{',0,call['span'][0]),text.rfind('}',0,call['span'][0]))+1:call['span'][0]]
            suffix=text[call['span'][1]:].lstrip()
            before=[token for token in tokens if token[2]<=call['span'][0]]
            if before and before[-1][0] in (';','{','}') and suffix.startswith(';'): call['result_use']={'kind':'discarded_expression'}
            elif re.search(r'\b([A-Za-z_]\w*)\s*=\s*$',prefix):
                call['result_use']={'kind':'assigned_expression','variable':re.search(r'\b([A-Za-z_]\w*)\s*=\s*$',prefix).group(1)}
    return {'method':method,'body_span':[tokens[begin][1],tokens[end][2]],'calls':calls,
            'analysis':'lexical_only','limitations':['No symbol binding, control flow, overload, type, dynamic dispatch, or semantic equivalence analysis.',
            'Argument expressions and result-use labels are syntactic; unknown uses are not missing uses.']}


def rewind(writer: EvidenceWriter, path, entity_id, method, version, binary):
    if not version: raise ValueError('Rewind version or commit is required')
    text=Path(path).read_text(encoding='utf-8-sig'); parsed=extract_calls(text,method)
    binary_sha=digest(binary); check_binary(writer,binary_sha)
    options={'entity_id':entity_id,'method':method,'binary_sha256':binary_sha,'attribution_status':'user_declared_unverified','extractor_version':1}
    sid=writer.snapshot(Snapshot('rewind',path,version=version,options=options,
        limitations=['Source is a decompiler candidate, not independently verified behavior.',
                     'Method/entity/binary association is user declared, not verified by the bridge.',
                     'Lexical call extraction does not establish symbol identity or completeness.']))
    if not writer.has_snapshot_data(sid):
        writer.observation(Observation(sid,entity_id,'rewind_csharp',{'source':text,**parsed},'method:'+method))
    return sid
