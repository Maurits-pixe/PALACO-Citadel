"""Measure repeated real signature-envelope verification without changing admission.

Counts are deterministic, not wall-clock performance claims. No production
instrumentation, caching, network calls or weakened checks.
"""
import unittest
from contextlib import ExitStack
from unittest.mock import patch
import test_visitcard_v195_rotated_admission as fixture
import visitcard_v190_quarantine_succession as qsucc
import visitcard_v192_rotated_quarantine_checkpoint as qcp
import visitcard_v196_succession_publication as qpub
import visitcard_v200_external_custody as qcust
import visitcard_v213_checkpoint_succession as csucc
import visitcard_v215_rotated_custody_checkpoint as ccp
import visitcard_v220_checkpoint_publication as cpub
import visitcard_v224_publication_custody as ccust
import visitcard_v235_publication_registry_succession as rsucc
import visitcard_v237_rotated_publication_registry_checkpoint as rcp
import visitcard_v241_registry_checkpoint_publication as rpub
import visitcard_v245_registry_publication_custody as rcust
import visitcard_v151_source_admission as admission

class VerificationCostTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedAdmissionTests("test_two_rotations_admit")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def test_real_envelope_counts_across_three_fences(self):
        # Each of three tiers is checked directly and again inside its
        # publication and custody layers. Succession has two envelopes
        # per rotation; the first tier checks two checkpoint envelopes.
        modules=(qsucc,qcp,qpub,qcust,csucc,ccp,cpub,ccust,rsucc,rcp,rpub,rcust)
        expected=(36,18,18,6,36,27,18,6,36,27,18,6)
        with ExitStack() as stack:
            counters=[stack.enter_context(patch.object(m,"verify_envelope",
                wraps=m.verify_envelope)) for m in modules]
            self.assertEqual(self.f.verify(),
                (True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            counts=tuple(p.call_count for p in counters)
            self.assertEqual(counts,expected)
            for counter in counters:
                for call in counter.call_args_list:
                    self.assertEqual(len(call.args[0]["signatures"]),2)
        self.assertEqual(sum(counts),252)
        self.assertFalse(self.f.db.in_transaction)

    def test_each_registry_custody_fence_is_mandatory(self):
        for failure_at in (1,2,3):
            with self.subTest(failure_at=failure_at):
                original=admission.verify_registry_publication_custody
                calls=[]
                def verify(**kwargs):
                    calls.append(1)
                    if len(calls)==failure_at:
                        return False,"TEST_CUSTODY_FENCE_DENIED"
                    return original(**kwargs)
                with patch.object(admission,"verify_registry_publication_custody",side_effect=verify):
                    self.assertEqual(self.f.verify(),(False,"TEST_CUSTODY_FENCE_DENIED"))
                self.assertEqual(len(calls),failure_at)
                self.f.unchanged()

    def test_execution_remains_denied(self):
        self.assertFalse(admission.execution_permitted())
