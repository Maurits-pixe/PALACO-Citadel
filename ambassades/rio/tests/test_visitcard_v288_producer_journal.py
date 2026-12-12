"""v28.8 local atomic journal, real producer signatures and prior replay."""
import hashlib
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import test_visitcard_v287_signed_producer_handoff as prior
import visitcard_v288_producer_journal as candidate
from visitcard_v287_signed_producer_handoff import policy_bytes, statement, DOMAIN
from visitcard_v286_immutable_custody_handoff import create_handoff


def pin(raw):
    return hashlib.sha256(raw).hexdigest()


class ProducerJournalTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.SignedProducerTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "journal.db"
        self.db = sqlite3.connect(self.path)
        self.addCleanup(lambda: self.db.close())
        self.scope = dict(producer_id=self.f.producer, registry_identity=self.f.identity)
        self.key = self.f.key
        self.public = self.f.public
        self.policy = self.make_policy(1, "ACTIVE")
        result = candidate.initialize(db=self.db, **self.scope, policy_raw=self.policy,
                                      expected_policy_sha256=pin(self.policy))
        self.assertTrue(result[0], result)
        self.head = result[2]

    def make_policy(self, revision, state, public=None):
        return policy_bytes(**self.scope, key_sha256=pin(self.public if public is None else public),
                            revision=revision, state=state)

    def update(self, policy, head=None):
        return candidate.update_policy(db=self.db, **self.scope,
            expected_head=self.head if head is None else head, policy_raw=policy,
            expected_policy_sha256=pin(policy))

    def package(self, *, sequence=1, previous=candidate.ZERO, policy=None, key=None,
                public=None, config=None):
        data = dict(self.f.f.params() if config is None else config)
        data.pop("db")
        raw, digest = create_handoff(data)
        signed = statement(**self.scope, package_sha256=digest,
            policy_sha256=pin(self.policy if policy is None else policy),
            sequence=sequence, previous_sha256=previous)
        return dict(raw=raw, expected_sha256=digest,
            public_key=self.public if public is None else public,
            signature=(self.key if key is None else key).sign(DOMAIN + signed))

    def consume(self, package, head=None):
        return candidate.consume(db=self.db, **self.scope,
            expected_head=self.head if head is None else head, **package)

    def test_signed_full_replay_and_restart_rejects_duplicate(self):
        package = self.package()
        result = self.consume(package)
        self.assertEqual(result[:2], (True, candidate.PASS))
        self.db.close()
        self.db = sqlite3.connect(self.path)
        self.assertEqual(self.consume(package, result[2])[:2],
                         (False, "PRODUCER_PACKAGE_REPLAY"))
        self.assertFalse(self.db.in_transaction)

    def test_stale_head_refused_before_verification(self):
        package = self.package()
        result = self.consume(package)
        self.assertTrue(result[0])
        with patch.object(candidate, "verify_signed") as upstream:
            self.assertEqual(self.consume(package)[:2],
                             (False, "PRODUCER_JOURNAL_HEAD_DIVERGENCE"))
            upstream.assert_not_called()

    def test_revocation_and_permanent_local_key_retirement(self):
        revoked = self.make_policy(2, "REVOKED")
        result = self.update(revoked)
        self.assertTrue(result[0], result)
        self.head = result[2]
        self.assertEqual(self.consume(self.package())[:2], (False, "PRODUCER_KEY_REVOKED"))
        self.assertFalse(self.update(self.make_policy(3, "ACTIVE"))[0])
        self.assertFalse(self.update(self.make_policy(1, "ACTIVE"))[0])

    def test_new_key_rotation_and_old_key_reuse_refused(self):
        result = self.update(self.make_policy(2, "REVOKED"))
        self.assertTrue(result[0])
        self.head = result[2]
        key = Ed25519PrivateKey.generate()
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        policy = self.make_policy(3, "ACTIVE", public)
        result = self.update(policy)
        self.assertTrue(result[0], result)
        self.head = result[2]
        result = self.consume(self.package(policy=policy, key=key, public=public))
        self.assertTrue(result[0], result)
        self.head = result[2]
        result = self.update(self.make_policy(4, "REVOKED", public))
        self.assertTrue(result[0])
        self.head = result[2]
        self.assertFalse(self.update(self.make_policy(5, "ACTIVE"))[0])

    def test_rotation_requires_explicit_revocation(self):
        key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.assertFalse(self.update(self.make_policy(2, "ACTIVE", key))[0])
        self.assertTrue(self.consume(self.package())[0])

    def test_wrong_signature_and_failed_verifier_leave_no_event(self):
        package = self.package()
        wrong = dict(package, signature=b"\x00"*64)
        self.assertFalse(self.consume(wrong)[0])
        self.f.f.upstream.return_value = (False, "SOURCE_REFUSED")
        self.assertEqual(self.consume(package)[:2], (False, "SOURCE_REFUSED"))
        self.assertEqual(self.db.execute("SELECT count(*) FROM main."+candidate.TABLE).fetchone(), (1,))
        self.assertFalse(self.db.in_transaction)

    def test_readback_failure_rolls_back_insert(self):
        original = candidate._history
        calls = 0
        def fail_second(*args):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise ValueError("synthetic readback fault")
            return original(*args)
        with patch.object(candidate, "_history", side_effect=fail_second):
            self.assertFalse(self.consume(self.package())[0])
        self.assertEqual(self.db.execute("SELECT count(*) FROM main."+candidate.TABLE).fetchone(), (1,))
        self.assertTrue(self.consume(self.package())[0])

    def test_reinitialize_and_direct_update_delete_refused(self):
        self.assertFalse(candidate.initialize(db=self.db, **self.scope, policy_raw=self.policy,
                         expected_policy_sha256=pin(self.policy))[0])
        for sql in ("UPDATE main."+candidate.TABLE+" SET pin='x'",
                    "DELETE FROM main."+candidate.TABLE):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(sql)
            self.db.rollback()

    def test_wrong_scope_and_policy_pin(self):
        self.assertFalse(candidate.update_policy(db=self.db, **dict(self.scope, producer_id="f"*64),
            expected_head=self.head, policy_raw=self.make_policy(2, "REVOKED"),
            expected_policy_sha256=pin(self.make_policy(2, "REVOKED")))[0])
        self.assertFalse(candidate.update_policy(db=self.db, **self.scope,
            expected_head=self.head, policy_raw=self.make_policy(2, "REVOKED"),
            expected_policy_sha256="f"*64)[0])

    def test_caller_transaction_preserved(self):
        self.db.execute("BEGIN")
        self.assertFalse(self.consume(self.package())[0])
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        self.assertFalse(candidate.execution_permitted())

    def test_second_connection_cannot_accept_stale_head(self):
        second = sqlite3.connect(self.path)
        self.addCleanup(second.close)
        package = self.package()
        self.assertTrue(self.consume(package)[0])
        self.assertEqual(candidate.consume(db=second, **self.scope, expected_head=self.head,
            **package)[:2], (False, "PRODUCER_JOURNAL_HEAD_DIVERGENCE"))

    def test_signed_historical_divergence_refused(self):
        h = [self.f.f.make_pair(1, checkpoint_history_sha256="f"*64), self.f.f.history[1]]
        package = self.package(config=self.f.f.params(h))
        self.assertEqual(self.consume(package)[:2], (False, "CUSTODY_HISTORICAL_SOURCE_DIVERGENCE"))
