"""Bounded value fingerprint, not a lock or live execution measurement."""
import hashlib

MAX_BYTES=40*1024*1024
MAX_NODES=200000
MAX_DEPTH=32
MAX_CONTAINER=8192

def evidence_identity(*,marker,runtime,source):
    digest=hashlib.sha256(b"PALACO-RIO-V154-EVIDENCE-IDENTITY\x00")
    total=0
    nodes=0

    def emit(tag,data):
        nonlocal total
        total+=len(data)+9
        if total>MAX_BYTES:
            raise ValueError("evidence byte budget")
        digest.update(tag)
        digest.update(len(data).to_bytes(8,"big"))
        digest.update(data)

    def visit(value,depth):
        nonlocal nodes
        nodes+=1
        if nodes>MAX_NODES or depth>MAX_DEPTH:
            raise ValueError("evidence structure budget")
        kind=type(value)
        if kind is bytes:
            emit(b"B",value)
        elif kind is str:
            if len(value)>MAX_BYTES:
                raise ValueError("evidence string budget")
            emit(b"S",value.encode("utf-8"))
        elif kind is int:
            if value.bit_length()>64:
                raise ValueError("evidence integer budget")
            emit(b"I",str(value).encode("ascii"))
        elif kind is bool:
            emit(b"T",b"1" if value else b"0")
        elif value is None:
            emit(b"N",b"")
        elif kind is list:
            if len(value)>MAX_CONTAINER:
                raise ValueError("evidence list budget")
            emit(b"L",len(value).to_bytes(8,"big"))
            for item in value:
                visit(item,depth+1)
        elif kind is dict:
            if len(value)>MAX_CONTAINER or any(type(k) is not str for k in value):
                raise ValueError("evidence mapping budget or key type")
            emit(b"D",len(value).to_bytes(8,"big"))
            for key in sorted(value):
                visit(key,depth+1)
                visit(value[key],depth+1)
        else:
            raise ValueError("unsupported evidence value")

    visit({"marker":marker,"runtime":runtime,"source":source},0)
    return digest.hexdigest()

def execution_permitted(*args,**kwargs):
    return False
