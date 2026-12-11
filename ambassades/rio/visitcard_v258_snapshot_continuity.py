"""Historical snapshot continuity against independently retained anchors.

The caller supplies current and minimum pins through trusted channels.
This establishes monotonic prefix continuity, not wall-clock freshness,
and does not persist or advance the trusted minimum.
"""
import hmac
from visitcard_v256_snapshot_admission import inspect as verify_snapshot, _pin, MAX_RECORDS

def inspect(*,snapshot,expected_sha256,expected_count,minimum_count,trusted_prefix_sha256):
    try:
        if (type(minimum_count) is not int or not 0<=minimum_count<=MAX_RECORDS
            or type(expected_count) is not int or not 0<=expected_count<=MAX_RECORDS
            or not _pin(trusted_prefix_sha256) or not _pin(expected_sha256)):
            return False,"INVALID_HISTORICAL_SNAPSHOT_CONTINUITY"
        if expected_count<minimum_count:
            return False,"HISTORICAL_SNAPSHOT_ROLLBACK"
        result=verify_snapshot(snapshot=snapshot,expected_sha256=expected_sha256,
            expected_count=expected_count)
        if result!=(True,"VERIFIED_EXTERNALLY_PINNED_HISTORICAL_SNAPSHOT_HOLD"):
            return result
        if not hmac.compare_digest(snapshot.digests[minimum_count],trusted_prefix_sha256):
            return False,"HISTORICAL_SNAPSHOT_TRUSTED_PREFIX_DIVERGENCE"
        return True,"VERIFIED_HISTORICAL_SNAPSHOT_CONTINUITY_HOLD"
    except (ValueError,TypeError,KeyError,IndexError,OverflowError,RecursionError,RuntimeError):
        return False,"INVALID_HISTORICAL_SNAPSHOT_CONTINUITY"

def execution_permitted(*args,**kwargs):
    return False
