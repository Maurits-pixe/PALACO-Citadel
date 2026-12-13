"""Real synthetic Ed25519 producer signatures and full upstream replay."""
import hashlib
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import test_visitcard_v281_historical_custody_source_replay as prior
import visitcard_v287_signed_producer_handoff as candidate
from visitcard_v286_immutable_custody_handoff import create_handoff


def pin(raw):
    return hashlib.sha256(raw).hexdigest()


class SignedProducerTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.HistoricalCustodySourceReplayTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.producer = "e" * 64
        self.identity = self.f.f.identity

    def params(self, *, config=None, state="ACTIVE", revision=3, sequence=2,
               previous="a"*64, registry=None):
        data = dict(self.f.params() if config is None else config)
        db = data.pop("db")
        raw, digest = create_handoff(data)
        identity = self.identity if registry is None else registry
        policy = candidate.policy_bytes(producer_id=self.producer,
            registry_identity=identity, key_sha256=pin(self.public),
            revision=revision, state=state)
        pp = pin(policy)
        signed = candidate.statement(producer_id=self.producer,
            registry_identity=identity, package_sha256=digest, policy_sha256=pp,
            sequence=sequence, previous_sha256=previous)
        return dict(db=db, raw=raw, expected_sha256=digest, policy_raw=policy,
            expected_policy_sha256=pp, minimum_policy_revision=3,
            expected_producer_id=self.producer, expected_registry_identity=identity,
            public_key=self.public, expected_sequence=sequence,
            expected_previous_sha256=previous, signature=self.key.sign(candidate.DOMAIN+signed))

    def test_signed_full_replay(self):
        self.assertEqual(candidate.verify_in_transaction(**self.params()),
                         (True, candidate.PASS))
        self.f.upstream.assert_called_once()

    def test_revoked_key_refused_even_with_valid_signature(self):
        with patch.object(candidate, "_decode") as decoder:
            self.assertEqual(candidate.verify_in_transaction(**self.params(state="REVOKED")),
                             (False, "PRODUCER_KEY_REVOKED"))
            decoder.assert_not_called()

    def test_stale_policy_revision(self):
        self.assertEqual(candidate.verify_in_transaction(**self.params(revision=2)),
                         (False, "PRODUCER_POLICY_ROLLBACK"))

    def test_policy_pin_before_decode(self):
        args = self.params()
        args["policy_raw"] += b" "
        with patch.object(candidate, "_decode") as decoder:
            self.assertEqual(candidate.verify_in_transaction(**args),
                             (False, "PRODUCER_POLICY_PIN_DIVERGENCE"))
            decoder.assert_not_called()

    def test_noncanonical_policy_refused_with_new_pin(self):
        args = self.params()
        args["policy_raw"] += b" "
        args["expected_policy_sha256"] = pin(args["policy_raw"])
        self.assertEqual(candidate.verify_in_transaction(**args),
                         (False, "INVALID_PRODUCER_POLICY"))

    def test_wrong_identity_or_key(self):
        for changed in ({"expected_producer_id": "f"*64},
                        {"public_key": Ed25519PrivateKey.generate().public_key().public_bytes(
                            Encoding.Raw, PublicFormat.Raw)},
                        {"expected_registry_identity": "f"*64}):
            args = dict(self.params(), **changed)
            self.assertEqual(candidate.verify_in_transaction(**args),
                             (False, "PRODUCER_IDENTITY_DIVERGENCE"))

    def test_stale_sequence_and_wrong_predecessor_refused(self):
        for changed in ({"expected_sequence": 3},
                        {"expected_previous_sha256": "b"*64}):
            with patch.object(candidate, "_decode") as decoder:
                self.assertFalse(candidate.verify_in_transaction(**dict(self.params(), **changed))[0])
                decoder.assert_not_called()

    def test_bad_signature_or_wrong_domain(self):
        args = self.params()
        bad = bytes([args["signature"][0] ^ 1]) + args["signature"][1:]
        self.assertFalse(candidate.verify_in_transaction(**dict(args, signature=bad))[0])
        signed = candidate.statement(producer_id=self.producer,
            registry_identity=self.identity, package_sha256=args["expected_sha256"],
            policy_sha256=args["expected_policy_sha256"], sequence=2,
            previous_sha256="a"*64)
        self.assertFalse(candidate.verify_in_transaction(
            **dict(args, signature=self.key.sign(signed)))[0])

    def test_package_pin_and_signed_wrong_package_scope(self):
        args = self.params()
        self.assertEqual(candidate.verify_in_transaction(**dict(args, raw=args["raw"]+b" ")),
                         (False, "CUSTODY_HANDOFF_PIN_DIVERGENCE"))
        self.assertEqual(candidate.verify_in_transaction(**self.params(registry="f"*64)),
                         (False, "PRODUCER_PACKAGE_SCOPE_DIVERGENCE"))

    def test_invalid_genesis_predecessor_and_bool_sequence(self):
        with self.assertRaises(ValueError):
            self.params(sequence=1)
        args = self.params(sequence=1, previous=candidate.ZERO)
        self.assertEqual(candidate.verify_in_transaction(**args), (True, candidate.PASS))
        self.assertFalse(candidate.verify_in_transaction(**dict(args, expected_sequence=True))[0])

    def test_signed_false_history_still_refused(self):
        h = [self.f.make_pair(1, checkpoint_history_sha256="f"*64), self.f.history[1]]
        self.assertEqual(candidate.verify_in_transaction(**self.params(config=self.f.params(h))),
                         (False, "CUSTODY_HISTORICAL_SOURCE_DIVERGENCE"))

    def test_repeated_read_is_not_durable_consumption(self):
        args = self.params()
        for _ in range(2):
            self.assertEqual(candidate.verify_in_transaction(**args), (True, candidate.PASS))
        self.assertFalse(candidate.execution_permitted())

    def test_upstream_refusal_and_transaction_cleanup(self):
        args = self.params()
        self.f.upstream.return_value = (False, "SOURCE_REFUSED")
        self.assertEqual(candidate.verify_in_transaction(**args), (False, "SOURCE_REFUSED"))
        self.f.f.db.rollback()
        self.assertFalse(candidate.verify_in_transaction(**args)[0])
        self.assertEqual(candidate.inspect(**args), (False, "SOURCE_REFUSED"))
        self.assertFalse(self.f.f.db.in_transaction)
