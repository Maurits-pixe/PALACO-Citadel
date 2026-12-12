"""Verify supplied source evidence; external current pins remain prerequisites."""
from visitcard_v147_source_provenance import verify_provenance,graph
from visitcard_v149_git_object_proof import verify_git_source
from visitcard_v142_runtime_attestation import REQUIRED
from visitcard_v74_trusted_time import _digest

def verify_source_binding(*,identity,marker_pin,runtime,evidence):
    try:
        if type(evidence) is not dict or set(evidence)!={"commit_sha",
            "expected_commit_sha","commit_bytes","trees","files","attestation",
            "pinned_attestation_sha256","witness_keys"}:
            return False,"SOURCE_EVIDENCE_CONFIGURATION_INVALID"
        files=evidence["files"]
        runtime_files=runtime["files"]
        if (type(files) is not dict or type(runtime_files) is not dict
            or set(runtime_files)!=set(REQUIRED)
            or any(type(files.get(n)) is not bytes or type(runtime_files[n]) is not bytes
                   or files[n]!=runtime_files[n] for n in REQUIRED)):
            return False,"SOURCE_RUNTIME_BYTES_DIVERGENCE"
        keys=evidence["witness_keys"]
        runtime_keys=runtime["witness_keys"]
        if type(keys) is not dict or set(keys)&set(runtime_keys) or set(keys.values())&set(runtime_keys.values()):
            return False,"SOURCE_RUNTIME_WITNESS_REUSE"
        result=verify_provenance(identity=identity,marker_pin=marker_pin,
            release_pin=runtime["release_sha256"],commit_sha=evidence["commit_sha"],
            expected_commit_sha=evidence["expected_commit_sha"],files=files,
            attestation=evidence["attestation"],
            pinned_attestation_sha256=evidence["pinned_attestation_sha256"],
            witness_keys=keys)
        if result!=(True,"VERIFIED_STATIC_SOURCE_PROVENANCE_INFORMATIONAL_HOLD"):
            return result
        expected_graph=evidence["attestation"]["payload"]["graph"]
        result=verify_git_source(commit_sha=evidence["commit_sha"],
            expected_commit_sha=evidence["expected_commit_sha"],
            commit_bytes=evidence["commit_bytes"],trees=evidence["trees"],
            files=files,expected_graph_sha256=_digest(expected_graph))
        if result!=(True,"VERIFIED_GIT_SOURCE_OBJECTS_INFORMATIONAL_HOLD"):
            return result
        if graph(files)!=expected_graph:
            return False,"SOURCE_GRAPH_DIVERGENCE"
        return True,"VERIFIED_SOURCE_RUNTIME_BINDING_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError,SyntaxError):
        return False,"INVALID_SOURCE_RUNTIME_BINDING"

def execution_permitted(*args,**kwargs):
    return False
