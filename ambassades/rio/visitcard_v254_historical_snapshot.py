"""Detached canonical historical prefix evidence; draft diagnostic only.

Capture requires stable caller-owned input. A second canonical capture
detects divergence, not every possible concurrent ABA mutation.
No shared mutable state or persistent cache is retained.
"""
from typing import NamedTuple
from visitcard_v252_prefix_digest_candidate import prefix_digests
from visitcard_witness_enrollment import _canonical
from visitcard_v74_trusted_time import _digest
import json

class HistoricalSnapshot(NamedTuple):
    canonical_bytes: bytes
    digests: tuple

def capture(records):
    first=prefix_digests(records)
    raw=_canonical(records)
    detached=json.loads(raw)
    second=prefix_digests(detached)
    if first!=second or prefix_digests(records)!=second:
        raise ValueError("historical snapshot divergence")
    return HistoricalSnapshot(raw,second)

def materialize(snapshot):
    if type(snapshot) is not HistoricalSnapshot or type(snapshot.canonical_bytes) is not bytes:
        raise ValueError("invalid historical snapshot")
    records=json.loads(snapshot.canonical_bytes)
    if (_canonical(records)!=snapshot.canonical_bytes
        or type(snapshot.digests) is not tuple
        or prefix_digests(records)!=snapshot.digests
        or _digest(records)!=snapshot.digests[-1]):
        raise ValueError("historical snapshot identity divergence")
    return records

def execution_permitted(*args,**kwargs):
    return False
