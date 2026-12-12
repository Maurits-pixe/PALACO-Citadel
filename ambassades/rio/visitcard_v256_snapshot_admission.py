"""Bounded, externally pinned snapshot verification; no admission authority.

The expected digest must come from an independently trusted channel.
The byte cap bounds input, not peak parser memory. No freshness claim.
"""
import hashlib
import hmac
import re
from visitcard_v252_prefix_digest_candidate import MAX_BYTES, MAX_RECORDS
from visitcard_v254_historical_snapshot import HistoricalSnapshot, materialize

def _pin(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}",value) is not None

def inspect(*,snapshot,expected_sha256,expected_count):
    try:
        if (type(snapshot) is not HistoricalSnapshot
            or type(snapshot.canonical_bytes) is not bytes
            or type(snapshot.digests) is not tuple
            or type(expected_count) is not int
            or not 0<=expected_count<=MAX_RECORDS
            or not _pin(expected_sha256)):
            return False,"INVALID_HISTORICAL_SNAPSHOT_ADMISSION"
        raw=snapshot.canonical_bytes
        if not 2<=len(raw)<=MAX_BYTES:
            return False,"HISTORICAL_SNAPSHOT_BYTE_BUDGET"
        if len(snapshot.digests)!=expected_count+1 or not all(_pin(p) for p in snapshot.digests):
            return False,"HISTORICAL_SNAPSHOT_DIGEST_SHAPE"
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),expected_sha256):
            return False,"HISTORICAL_SNAPSHOT_EXTERNAL_ANCHOR_DIVERGENCE"
        if not hmac.compare_digest(snapshot.digests[-1],expected_sha256):
            return False,"HISTORICAL_SNAPSHOT_EXTERNAL_ANCHOR_DIVERGENCE"
        records=materialize(snapshot)
        if type(records) is not list or len(records)!=expected_count:
            return False,"HISTORICAL_SNAPSHOT_COUNT_DIVERGENCE"
        return True,"VERIFIED_EXTERNALLY_PINNED_HISTORICAL_SNAPSHOT_HOLD"
    except (ValueError,TypeError,KeyError,IndexError,OverflowError,RecursionError,RuntimeError):
        return False,"INVALID_HISTORICAL_SNAPSHOT_ADMISSION"

def execution_permitted(*args,**kwargs):
    return False
