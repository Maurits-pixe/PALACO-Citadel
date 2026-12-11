"""Candidate canonical JSON prefix digest calculator, not an admission gate.

Only exact JSON tree types are supported. Callers must supply a private,
stable snapshot; concurrent mutation is not supported. No cached state
survives a call. No authority is granted by a matching digest.
"""
import hashlib
from visitcard_witness_enrollment import _canonical

MAX_RECORDS=257
MAX_BYTES=40*1024*1024
MAX_NODES=200000
MAX_DEPTH=32
MAX_CONTAINER=8192

def prefix_digests(records):
    """Return SHA256(canonical(records[:i])) for i=0..len(records)."""
    if type(records) is not list or len(records)>MAX_RECORDS:
        raise ValueError("invalid prefix records")
    nodes=0
    size=0
    def validate(value,depth):
        nonlocal nodes,size
        nodes+=1
        if nodes>MAX_NODES or depth>MAX_DEPTH:
            raise ValueError("prefix structure budget exceeded")
        kind=type(value)
        if kind is dict:
            if len(value)>MAX_CONTAINER:
                raise ValueError("prefix container budget exceeded")
            for key,child in value.items():
                if type(key) is not str:
                    raise ValueError("non-string JSON key")
                validate(key,depth+1)
                validate(child,depth+1)
        elif kind is list:
            if len(value)>MAX_CONTAINER:
                raise ValueError("prefix container budget exceeded")
            for child in value:
                validate(child,depth+1)
        elif kind is str:
            size+=len(value.encode("utf-8"))
        elif kind is int:
            if value.bit_length()>4096:
                raise ValueError("integer budget exceeded")
            size+=len(str(value))
        elif kind is bool or value is None:
            size+=5
        else:
            raise ValueError("unsupported JSON value")
        if size>MAX_BYTES:
            raise ValueError("prefix input budget exceeded")
    state=hashlib.sha256(b"[")
    def closed():
        fork=state.copy()
        fork.update(b"]")
        return fork.hexdigest()
    result=[closed()]
    encoded_size=2
    for i,record in enumerate(records):
        validate(record,1)
        raw=_canonical(record)
        encoded_size+=len(raw)+(1 if i else 0)
        if encoded_size>MAX_BYTES:
            raise ValueError("canonical prefix byte budget exceeded")
        if i:
            state.update(b",")
        state.update(raw)
        result.append(closed())
    return tuple(result)

def execution_permitted(*args,**kwargs):
    return False
