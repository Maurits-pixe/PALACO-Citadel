"""Historical recovery witness succession with authentic rotation receipts."""
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import test_visitcard_v307_rotation_ledger as prior
import visitcard_v305_encrypted_archive_ledger as lifecycle
import visitcard_v304_encrypted_custody as storage
import visitcard_v306_key_rotation as rotation
import visitcard_v308_recovery_succession as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


def public(private):
    return {n:k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw) for n,k in private.items()}


class RecoverySuccessionTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.RotationLedgerTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.initial=self.f.f.private
        self.incoming={n:Ed25519PrivateKey.generate() for n in ("recovery-next1","recovery-next2")}
        self.rotations=()
        self.ledger=dict(self.f.original["ledger"])
        self.current=self.initial

    def advance(self):
        journal=self.f.f.f
        journal.append("RETIRE",self.f.f.new_pin)
        new=storage.key_pin(AESGCM.generate_key(bit_length=256))
        journal.append("ACTIVATE",new)
        self.ledger=journal.params(active=new)
        self.ledger.pop("db",None)
        self.anchor(4,new)

    def anchor(self,minimum,active):
        self.ledger["minimum_count"]=minimum
        self.ledger["trusted_prefix_head"]=_hash(self.ledger["events"][minimum-1])
        bindings,_=lifecycle.replay(**{k:self.ledger[k] for k in rotation.REPLAY_FIELDS})
        p=lifecycle.checkpoint_subject(federation_id=self.ledger["federation_id"],
            count=self.ledger["expected_count"],head=self.ledger["expected_head"],
            minimum_count=minimum,trusted_prefix_head=self.ledger["trusted_prefix_head"],
            bindings=bindings,active_key=active,custody_keys=self.ledger["custody_keys"],
            archive_roster_pin=self.ledger["archive_roster_pin"])
        raw=_canonical(sign(p,self.f.f.f.private,lifecycle.CHECKPOINT_DOMAIN))
        self.ledger.update(checkpoint_raw=raw,expected_checkpoint_sha256=_hash(raw))

    def rotate(self,effective=5,**changes):
        old,new=public(self.initial),public(self.incoming)
        p=candidate.transition(federation_id=self.ledger["federation_id"],generation=1,
            effective_count=effective,lifecycle_prefix=_hash(self.ledger["events"][effective-2]),
            previous_pin=candidate.ZERO,outgoing_keys=old,incoming_keys=new,
            retired=tuple(sorted(_hash(k) for k in old.values())))
        p.update(changes)
        self.rotations=(_canonical(dict(outgoing=sign(p,self.initial,candidate.OUT),
                                      incoming=sign(p,self.incoming,candidate.IN))),)
        self.current=self.incoming

    def params(self,previous=(),**changes):
        args=self.f.params(ledger=self.ledger,previous=previous)
        p=candidate.subject(federation_id=self.ledger["federation_id"],entries=args["entries"],
            previous_entries=previous,ledger_head=self.ledger["expected_head"],
            ledger_checkpoint_pin=self.ledger["expected_checkpoint_sha256"],
            recovery_roster_pin=roster(public(self.initial)),witness_keys=args["witness_keys"],
            succession_sha256=candidate.succession_pin(self.rotations),
            current_recovery_roster_pin=roster(public(self.current)))
        p.update(changes)
        raw=_canonical(sign(p,self.f.private,candidate.DOMAIN))
        return dict(args,checkpoint_raw=raw,expected_checkpoint_sha256=_hash(raw),
            rotations=self.rotations,expected_succession_sha256=candidate.succession_pin(self.rotations),
            minimum_succession_count=0,trusted_succession_prefix_sha256=candidate.succession_pin(()),
            expected_current_recovery_roster_sha256=roster(public(self.current)))

    def test_legacy_generation_with_new_checkpoint(self):
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))
        self.assertFalse(candidate.execution_permitted())

    def test_old_proof_survives_new_recovery_roster(self):
        self.advance()
        self.rotate()
        self.assertEqual(candidate.inspect(**self.params(previous=self.f.entries)),(True,candidate.PASS))

    def test_anchored_succession_prefix(self):
        self.advance()
        self.rotate()
        a=self.params()
        a.update(minimum_succession_count=1,
                 trusted_succession_prefix_sha256=candidate.succession_pin(self.rotations))
        self.assertEqual(candidate.inspect(**a),(True,candidate.PASS))

    def test_wrong_succession_prefix(self):
        self.advance()
        self.rotate()
        a=self.params()
        a.update(minimum_succession_count=1,trusted_succession_prefix_sha256="f"*64)
        self.assertFalse(candidate.inspect(**a)[0])

    def test_unanchored_effective_boundary(self):
        self.advance()
        self.rotate(effective=6)
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_wrong_signed_lifecycle_prefix(self):
        self.advance()
        self.rotate(lifecycle_prefix_sha256="f"*64)
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_reuse_of_outgoing_roster(self):
        self.advance()
        self.incoming=self.initial
        self.rotate()
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_reuse_of_checkpoint_witness(self):
        self.advance()
        self.incoming=self.f.private
        self.rotate()
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_wrong_current_roster(self):
        self.advance()
        self.rotate()
        self.assertFalse(candidate.inspect(**dict(self.params(),
            expected_current_recovery_roster_sha256=roster(public(self.initial))))[0])

    def test_old_proof_refused_in_new_generation(self):
        self.anchor(3,self.f.f.new_pin)
        self.rotate(effective=4)
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_missing_rotation_bytes(self):
        self.advance()
        self.rotate()
        self.assertFalse(candidate.inspect(**dict(self.params(),rotations=()))[0])

    def test_wrong_signed_checkpoint(self):
        self.assertFalse(candidate.inspect(**self.params(succession_sha256="f"*64))[0])

    def test_transaction_boundary(self):
        a=self.params()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.inspect(**a)[0])
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(candidate.verify_in_transaction(**a),(True,candidate.PASS))
        self.db.rollback()
