import base64
import copy
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import visitcard_v117_snapshot_conflicts as conflicts
import visitcard_v113_snapshot_attestation as attestation
from visitcard_v112_snapshot import ROLES
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class SnapshotConflictTests(unittest.TestCase):
    def setUp(self):
        self.private={n:Ed25519PrivateKey.generate() for n in ("w1","w2")}
        roster={n:k.public_key().public_bytes_raw().hex() for n,k in self.private.items()}
        self.succession=dict(initial_roster=roster,pinned_initial_sha256=_digest(roster),
            history=[],previous_history=[],pinned_previous_sha256=_digest([]),
            pinned_history_sha256=_digest([]),pinned_active_roster_sha256=_digest(roster))
        self.record={"scope":conflicts.SCOPE,"sequence":1,
            "previous_sha256":conflicts.GENESIS,"generation":0,
            "left":self.view("1"),"right":self.view("2"),"go13":"HOLD"}

    def view(self,marker,history="b"*64):
        v=dict(checkpoint="a"*64,history_pin=history,pins={r:marker*64 for r in ROLES})
        payload=attestation.subject(generation=0,**v)
        v["signatures"]={n:base64.urlsafe_b64encode(
            k.sign(attestation.DOMAIN+n.encode()+b"\x00"+_canonical(payload))
            ).rstrip(b"=").decode() for n,k in self.private.items()}
        return v

    def verify(self,ledger=None,previous=None,**changes):
        ledger=[self.record] if ledger is None else ledger
        previous=[] if previous is None else previous
        args=dict(snapshot_succession=self.succession,ledger=ledger,previous_ledger=previous,
            pinned_previous_sha256=_digest(previous),pinned_ledger_sha256=_digest(ledger))
        args.update(changes)
        return conflicts.verify_conflict_ledger(**args)

    def test_authentic_equivocation(self):
        self.assertEqual(self.verify(),(False,"AUTHENTIC_SNAPSHOT_CONFLICT_QUARANTINED"))

    def test_empty_ledger(self):
        self.assertTrue(self.verify(ledger=[])[0])

    def test_forged_evidence(self):
        self.record["right"]["signatures"]=self.record["left"]["signatures"]
        self.assertEqual(self.verify(),(False,"INVALID_SNAPSHOT_CONFLICT_EVIDENCE"))

    def test_identical_views_not_conflict(self):
        self.record["right"]=copy.deepcopy(self.record["left"])
        self.assertEqual(self.verify(),(False,"SNAPSHOT_CONFLICT_NOT_ESTABLISHED"))

    def test_changed_history_context_not_proven_conflict(self):
        self.record["right"]=self.view("2",history="c"*64)
        self.assertEqual(self.verify(),(False,"SNAPSHOT_CONFLICT_NOT_ESTABLISHED"))

    def test_historical_conflict_removal_denied(self):
        self.assertEqual(self.verify(ledger=[],previous=[self.record]),
            (False,"SNAPSHOT_CONFLICT_LEDGER_ROLLBACK_OR_FORK"))

    def test_previous_conflict_still_quarantined(self):
        self.assertEqual(self.verify(previous=[self.record]),
            (False,"AUTHENTIC_SNAPSHOT_CONFLICT_QUARANTINED"))

    def test_reversed_duplicate_denied(self):
        other=copy.deepcopy(self.record)
        other.update(sequence=2,previous_sha256=_digest(self.record),
            left=self.record["right"],right=self.record["left"])
        self.assertEqual(self.verify(ledger=[self.record,other]),
            (False,"SNAPSHOT_CONFLICT_DUPLICATE"))

    def test_wrong_predecessor_denied(self):
        self.record["previous_sha256"]="f"*64
        self.assertFalse(self.verify()[0])

    def test_wrong_independent_pin_denied(self):
        self.assertFalse(self.verify(pinned_ledger_sha256="f"*64)[0])

    def test_execution_denied(self):
        self.assertFalse(conflicts.execution_permitted())
