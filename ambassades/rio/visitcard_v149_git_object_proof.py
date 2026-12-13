"""Verify raw SHA-1 Git objects against a trusted commit and SHA-256 source graph.

No network retrieval, Git signature verification, or live execution measurement.
SHA-1 Git identity is supplemented by independently trusted SHA-256 source pins.
"""
import hashlib
from visitcard_v147_source_provenance import graph
from visitcard_v126_consumption_highwater import _hex
from visitcard_v74_trusted_time import _digest

MAX_TREES=64
MAX_TREE_BYTES=2*1024*1024
MAX_OBJECT_BYTES=16*1024*1024
MAX_ENTRIES=32768
MAX_COMMIT_BYTES=65536

def _oid(value):
    return type(value) is str and len(value)==40 and all(c in "0123456789abcdef" for c in value)

def object_id(kind,data):
    if kind not in ("commit","tree","blob") or type(data) is not bytes:
        raise ValueError("invalid Git object")
    header=kind.encode()+b" "+str(len(data)).encode()+b"\x00"
    return hashlib.sha1(header+data).hexdigest()

def _tree(data):
    entries={}
    pos=0
    previous=None
    while pos<len(data):
        if len(entries)>=MAX_ENTRIES:
            raise ValueError("tree entry budget exceeded")
        space=data.index(b" ",pos)
        nul=data.index(b"\x00",space+1)
        mode=data[pos:space]
        name=data[space+1:nul]
        end=nul+21
        if (end>len(data) or mode not in (b"40000",b"100644",b"100755",b"120000",b"160000")
            or not name or name in (b".",b"..") or b"/" in name or name in entries):
            raise ValueError("invalid tree entry")
        order=name+(b"/" if mode==b"40000" else b"")
        if previous is not None and order<=previous:
            raise ValueError("noncanonical tree order")
        previous=order
        entries[name]=(mode,data[nul+1:end].hex())
        pos=end
    return entries

def verify_git_source(*,commit_sha,expected_commit_sha,commit_bytes,trees,files,
                      expected_graph_sha256):
    try:
        if not _oid(commit_sha) or commit_sha!=expected_commit_sha:
            return False,"GIT_COMMIT_PIN_MISMATCH"
        if (type(commit_bytes) is not bytes or not 0<len(commit_bytes)<=MAX_COMMIT_BYTES
            or object_id("commit",commit_bytes)!=commit_sha):
            return False,"GIT_COMMIT_OBJECT_MISMATCH"
        header,separator,_=commit_bytes.partition(b"\n\n")
        lines=header.split(b"\n")
        if (not separator or not lines[0].startswith(b"tree ")
            or sum(line.startswith(b"tree ") for line in lines)!=1):
            return False,"GIT_COMMIT_TREE_INVALID"
        root=lines[0][5:].decode("ascii")
        if not _oid(root):
            return False,"GIT_COMMIT_TREE_INVALID"
        if type(trees) is not dict or not 1<=len(trees)<=MAX_TREES:
            return False,"GIT_TREE_BUDGET_INVALID"
        total=len(commit_bytes)
        for oid,data in trees.items():
            if not _oid(oid) or type(data) is not bytes or len(data)>MAX_TREE_BYTES:
                return False,"GIT_TREE_OBJECT_INVALID"
            total+=len(data)
            if total>MAX_OBJECT_BYTES or object_id("tree",data)!=oid:
                return False,"GIT_TREE_OBJECT_MISMATCH"
        used=set()
        current=root
        count=0
        for directory in (b"ambassades",b"rio"):
            if current in used:
                return False,"GIT_TREE_CYCLE"
            used.add(current)
            entries=_tree(trees[current])
            count+=len(entries)
            mode,current=entries[directory]
            if mode!=b"40000":
                return False,"GIT_SOURCE_DIRECTORY_INVALID"
        if current in used:
            return False,"GIT_TREE_CYCLE"
        used.add(current)
        entries=_tree(trees[current])
        count+=len(entries)
        if count>MAX_ENTRIES or used!=set(trees):
            return False,"GIT_TREE_COVERAGE_INVALID"
        source_graph=graph(files)
        if not _hex(expected_graph_sha256) or _digest(source_graph)!=expected_graph_sha256:
            return False,"GIT_SOURCE_GRAPH_PIN_MISMATCH"
        for name,data in files.items():
            total+=len(data)
            if total>MAX_OBJECT_BYTES:
                return False,"GIT_OBJECT_BUDGET_EXCEEDED"
            mode,oid=entries[name.encode("ascii")]
            if mode not in (b"100644",b"100755") or object_id("blob",data)!=oid:
                return False,"GIT_SOURCE_BLOB_MISMATCH"
        return True,"VERIFIED_GIT_SOURCE_OBJECTS_INFORMATIONAL_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,
            RecursionError,SyntaxError):
        return False,"INVALID_GIT_SOURCE_PROOF"

def execution_permitted(*args,**kwargs):
    return False
