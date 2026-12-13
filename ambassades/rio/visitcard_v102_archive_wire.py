"""Decode explicitly tagged bytes and timezone-aware timestamps."""
from datetime import datetime

def decode_v99(value):
    remaining = 1000000
    def decode(item, depth):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > 64:
            raise ValueError("archive wire limits")
        if type(item) is dict:
            if "$bytes" in item or "$datetime" in item:
                if set(item) == {"$bytes"}:
                    raw = item["$bytes"]
                    if (type(raw) is not str or len(raw) > 8388608 or
                        len(raw) % 2 or any(c not in "0123456789abcdef" for c in raw)):
                        raise ValueError("invalid byte encoding")
                    return bytes.fromhex(raw)
                if set(item) == {"$datetime"}:
                    raw = item["$datetime"]
                    if type(raw) is not str or len(raw) > 64:
                        raise ValueError("invalid timestamp")
                    stamp = datetime.fromisoformat(raw)
                    if stamp.tzinfo is None or stamp.utcoffset() is None:
                        raise ValueError("missing timezone")
                    return stamp
                raise ValueError("invalid wire tag")
            if any(type(k) is not str for k in item):
                raise ValueError("invalid wire key")
            return {k: decode(v, depth+1) for k,v in item.items()}
        if type(item) is list:
            return [decode(v, depth+1) for v in item]
        if type(item) in (str,int,bool,type(None)):
            return item
        raise ValueError("invalid wire value")
    if type(value) is not dict:
        raise ValueError("expected parameter map")
    return decode(value, 0)
