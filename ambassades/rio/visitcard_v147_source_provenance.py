"""Verify supplied source bytes and static local import closure.

Not a Git object proof, live execution measurement, or dynamic import proof.
External commit, manifest and witness pins must come from trusted custody.
"""
import ast
import hashlib
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_v126_consumption_highwater import _hex
from visitcard_v142_runtime_attestation import REQUIRED

DOMAIN=b"PALACO-RIO-V147-SOURCE-PROVENANCE\x00"
ROOTS=frozenset(REQUIRED)|{"visitcard_v144_runtime_admission.py",
    "visitcard_v142_runtime_attestation.py","visitcard_v147_source_provenance.py"}
MAX_FILES=512
MAX_TOTAL_BYTES=8*1024*1024
MAX_FILE_BYTES=2*1024*1024
MAX_AST_NODES=250000

def _name(name):
    return (type(name) is str and name.endswith(".py")
        and name[:-3].isascii() and name[:-3].isidentifier()
        and name.startswith("visitcard_") and len(name)<=160)

def graph(files):
    if (type(files) is not dict or not ROOTS<=set(files)
        or len(files)>MAX_FILES or any(not _name(n) for n in files)):
        raise ValueError("invalid source coverage")
    total=0
    for data in files.values():
        if type(data) is not bytes or not 0<len(data)<=MAX_FILE_BYTES:
            raise ValueError("invalid source bytes")
        total+=len(data)
        if total>MAX_TOTAL_BYTES:
            raise ValueError("source budget exceeded")
    result={}
    pending=list(sorted(ROOTS))
    node_count=0
    while pending:
        name=pending.pop()
        if name in result:
            continue
        data=files[name]
        tree=ast.parse(data,filename=name)
        deps=set()
        external=set()
        for node in ast.walk(tree):
            node_count+=1
            if node_count>MAX_AST_NODES:
                raise ValueError("AST budget exceeded")
            if isinstance(node,ast.Import):
                modules=[a.name for a in node.names]
            elif isinstance(node,ast.ImportFrom):
                if node.level or node.module is None:
                    raise ValueError("relative import outside flat source contract")
                modules=[node.module]
            else:
                continue
            for module in modules:
                root=module.split(".")[0]
                if root.startswith("visitcard_"):
                    if root!=module:
                        raise ValueError("unsupported local package")
                    dependency=root+".py"
                    if dependency not in files:
                        raise ValueError("missing local dependency")
                    deps.add(dependency)
                else:
                    external.add(module)
        result[name]={"size":len(data),"sha256":hashlib.sha256(data).hexdigest(),
                      "local_imports":sorted(deps),"external_imports":sorted(external)}
        pending.extend(sorted(deps-set(result)))
    if set(result)!=set(files):
        raise ValueError("unreachable source file")
    return result

def subject(*,identity,marker_pin,release_pin,commit_sha,files):
    if (not all(_hex(v) for v in (identity,marker_pin,release_pin))
        or type(commit_sha) is not str or len(commit_sha)!=40
        or any(c not in "0123456789abcdef" for c in commit_sha)):
        raise ValueError("invalid source provenance subject")
    return {"version":1,"scope":"RIO-VISITCARD-V14.7-SOURCE-PROVENANCE",
        "registry_identity":identity,"marker_sha256":marker_pin,
        "release_sha256":release_pin,"repository":"Maurits-pixe/PALACO-Citadel",
        "commit_sha":commit_sha,"graph":graph(files),"go13":"HOLD"}

def verify_provenance(*,identity,marker_pin,release_pin,commit_sha,files,
        expected_commit_sha,attestation,pinned_attestation_sha256,witness_keys):
    try:
        if commit_sha!=expected_commit_sha:
            return False,"SOURCE_COMMIT_PIN_MISMATCH"
        expected=subject(identity=identity,marker_pin=marker_pin,
            release_pin=release_pin,commit_sha=commit_sha,files=files)
        if (type(attestation) is not dict or set(attestation)!={"payload","signatures"}
            or _canonical(attestation["payload"])!=_canonical(expected)
            or _digest(attestation)!=pinned_attestation_sha256):
            return False,"SOURCE_ATTESTATION_MISMATCH"
        if (type(witness_keys) is not dict or len(witness_keys)!=2
            or any(type(n) is not str or not 1<=len(n)<=128 or "\x00" in n
                   or type(k) is not bytes or len(k)!=32 for n,k in witness_keys.items())
            or len(set(witness_keys.values()))!=2
            or type(attestation["signatures"]) is not dict
            or set(attestation["signatures"])!=set(witness_keys)):
            return False,"SOURCE_QUORUM_INVALID"
        for name,key in witness_keys.items():
            Ed25519PublicKey.from_public_bytes(key).verify(
                _sig(attestation["signatures"][name]),
                DOMAIN+name.encode()+b"\x00"+_canonical(expected))
        return True,"VERIFIED_STATIC_SOURCE_PROVENANCE_INFORMATIONAL_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,
            RecursionError,SyntaxError,InvalidSignature):
        return False,"INVALID_SOURCE_PROVENANCE"

def execution_permitted(*args,**kwargs):
    return False
