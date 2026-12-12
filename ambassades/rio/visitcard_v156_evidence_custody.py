"""Detached evidence copies with bounded immutable internal representation.

Not a concurrency lock: callers must supply stable input during capture.
"""
from visitcard_v154_evidence_identity import evidence_identity

MAX_BYTES=40*1024*1024
MAX_NODES=200000
MAX_DEPTH=32
MAX_CONTAINER=8192

def capture(*,marker,runtime,source):
    nodes=0
    size=0
    def freeze(value,depth):
        nonlocal nodes,size
        nodes+=1
        size+=9
        if nodes>MAX_NODES or depth>MAX_DEPTH or size>MAX_BYTES:
            raise ValueError("snapshot structure budget")
        kind=type(value)
        if kind is dict:
            if len(value)>MAX_CONTAINER or any(type(k) is not str for k in value):
                raise ValueError("snapshot mapping")
            return ("dict",tuple((freeze(k,depth+1),freeze(value[k],depth+1))
                                  for k in sorted(value)))
        if kind is list:
            if len(value)>MAX_CONTAINER:
                raise ValueError("snapshot list")
            return ("list",tuple(freeze(v,depth+1) for v in value))
        if kind is str:
            if len(value)>MAX_BYTES:
                raise ValueError("snapshot string")
            size+=len(value.encode("utf-8"))
        elif kind is bytes:
            size+=len(value)
        elif kind is int:
            if value.bit_length()>64:
                raise ValueError("snapshot integer")
            size+=20
        elif kind is bool or value is None:
            size+=1
        else:
            raise ValueError("snapshot type")
        if size>MAX_BYTES:
            raise ValueError("snapshot byte budget")
        return ("atom",value)
    original=dict(marker=marker,runtime=runtime,source=source)
    before=evidence_identity(**original)
    frozen=freeze(original,0)
    if evidence_identity(**materialize(frozen))!=before or evidence_identity(**original)!=before:
        raise ValueError("snapshot capture divergence")
    return frozen,before

def materialize(frozen):
    """Produce a fresh detached mutable working copy from a trusted capture."""
    tag,value=frozen
    if tag=="dict":
        return {materialize(k):materialize(v) for k,v in value}
    if tag=="list":
        return [materialize(v) for v in value]
    if tag=="atom":
        return value
    raise ValueError("snapshot tag")

def execution_permitted(*args,**kwargs):
    return False
