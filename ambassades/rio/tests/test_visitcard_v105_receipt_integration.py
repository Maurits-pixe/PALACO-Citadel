"""Real v9.9 through v10.2 verification; only v9.8 upstream isolated."""
import copy
import unittest
from datetime import datetime
from unittest.mock import patch
from test_visitcard_v104_archive_integration import (
    ArchiveIntegrationTests, archive, succession, replay, role_sign, sign)
from test_visitcard_v99_receipt_registry import V99ReceiptRegistryTests
from visitcard_v99_receipt_registry import GENESIS
from visitcard_v91_publication_log import merkle_root

def wire(value):
    if isinstance(value, bytes):
        return {"$bytes":value.hex()}
    if isinstance(value, datetime):
        return {"$datetime":value.isoformat()}
    if isinstance(value, dict):
        return {k:wire(v) for k,v in value.items()}
    if isinstance(value,(list,tuple)):
        return [wire(v) for v in value]
    if type(value) in (str,int,bool,type(None)):
        return value
    raise TypeError('nonportable archive value: '+type(value).__name__)

class ReceiptIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.base=ArchiveIntegrationTests("test_real_archive_rotation")
        self.base.setUp()
        self.f=V99ReceiptRegistryTests("test_two_independent_receipts_for_each_observation")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.entries=copy.deepcopy(self.base.entries)
        self.rebind()

    def parameters(self):
        f=self.f
        records=f.flatten(f.receipts)
        upstream=f.v98()
        # The isolated v9.8 verifier does not consume live v9.6 dependencies.
        # Keep only the public custody keys needed by v9.9 and v10.0.
        v97=upstream['v97_parameters']
        upstream['v97_parameters']={
            'publication_witness_keys':v97['publication_witness_keys'],
            'v96_parameters':{'custodian_public_keys':v97['v96_parameters']['custodian_public_keys']}}
        return dict(v98_parameters=upstream,receipt_authorities=f.keys,
            witnessed_receipts=f.receipts,
            independently_pinned_receipt_sha256=archive._digest(records),
            independently_pinned_receipt_merkle_root_sha256=merkle_root(records),
            historical_conflict_ledger=[],independently_pinned_previous_conflicts=[],
            independently_pinned_previous_conflict_sha256=archive._digest([]),
            independently_pinned_conflict_head_sha256=GENESIS,
            independently_pinned_conflict_merkle_root_sha256=merkle_root([]),
            trusted_now=f.now)

    def rebind(self):
        previous=replay.GENESIS
        for i,(entry,keys) in enumerate(zip(self.entries,(self.base.old,self.base.new))):
            a=entry["archive"]
            a["v99_parameters"]=wire(self.parameters())
            a["previous_checkpoint_sha256"]=previous
            payload={"version":1,"scope":archive.SCOPE,"go13":"HOLD",
                "previous_checkpoint_sha256":previous,
                "ledger_sha256":archive._digest([]),"evidence_sha256":archive._digest([]),
                "receipt_history_sha256":a["v99_parameters"]["independently_pinned_receipt_sha256"],
                "archive_roster_sha256":archive._digest(a["archive_keys"]),"count":0}
            a["pinned_checkpoint_sha256"]=archive._digest(payload)
            a["attestations"]={n:sign(k,archive.DOMAIN+n.encode()+b"\x00"+
                archive._canonical(payload)) for n,k in keys.items()}
            if i:
                boundary={"scope":replay.SCOPE,"generation":i,
                    "previous_checkpoint_sha256":previous,
                    "transition_sha256":archive._digest(self.base.s["history"][i-1]),"go13":"HOLD"}
                entry["boundary_signatures"]={
                    "outgoing":role_sign(self.base.old,boundary,b"V102-OUTGOING"),
                    "incoming":role_sign(self.base.new,boundary,b"V102-INCOMING")}
            previous=a["pinned_checkpoint_sha256"]

    def verify(self):
        with patch("visitcard_v99_receipt_registry.verify_independent_witness_gossip",
                   return_value=(True,"ISOLATED_V98")):
            return replay.verify_archive_replay(succession=self.base.s,
                checkpoints=self.entries,previous_checkpoints=[],
                pinned_previous_sha256=archive._digest([]),
                pinned_history_sha256=archive._digest(self.entries))

    def test_authentic_receipts_two_generations(self):
        self.assertTrue(self.verify()[0],self.verify())

    def test_forged_receipt_even_with_resigned_archive(self):
        group=next(iter(self.f.receipts.values()))[0]
        group[0]["signature"]=group[1]["signature"]
        self.rebind()
        self.assertFalse(self.verify()[0])

    def test_missing_receipt_even_with_resigned_archive(self):
        next(iter(self.f.receipts.values()))[0].pop()
        self.rebind()
        self.assertFalse(self.verify()[0])

    def test_duplicate_receipt_even_with_resigned_archive(self):
        group=next(iter(self.f.receipts.values()))[0]
        group[1]=copy.deepcopy(group[0])
        self.rebind()
        self.assertFalse(self.verify()[0])

    def test_receipt_authority_key_reuse(self):
        ids=list(self.f.keys)
        self.f.keys[ids[1]]=self.f.keys[ids[0]]
        self.rebind()
        self.assertFalse(self.verify()[0])
