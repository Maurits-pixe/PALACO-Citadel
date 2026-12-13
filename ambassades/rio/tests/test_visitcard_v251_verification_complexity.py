"""Bounded diagnostic model regressions; no timing or capacity guarantees."""
import unittest
from dataclasses import FrozenInstanceError
import visitcard_v250_verification_cost_model as signatures
import visitcard_v251_prefix_cost_model as prefixes

class VerificationComplexityTests(unittest.TestCase):
    def estimate(self,q,c,r):
        return signatures.estimate(quarantine_generations=q,
            custody_generations=c,registry_generations=r)

    def prefix(self,c,r):
        return prefixes.estimate_prefix(custody_generations=c,registry_generations=r)

    def test_confirmed_three_generation_baseline(self):
        cost=self.estimate(3,3,3)
        self.assertEqual(cost.envelope_counts,(36,18,18,6,36,27,18,6,36,27,18,6))
        self.assertEqual((cost.envelopes,cost.signatures),(252,504))

    def test_minimum_counts(self):
        cost=self.estimate(2,1,1)
        self.assertEqual((cost.envelopes,cost.signatures),(96,192))
        self.assertEqual(self.prefix(1,1).total_elements,18)

    def test_maximum_counts(self):
        cost=self.estimate(257,257,257)
        self.assertEqual((cost.envelopes,cost.signatures),(23112,46224))
        self.assertEqual(self.prefix(257,257).total_elements,1188882)

    def test_independent_chain_lengths(self):
        for q,c,r in ((2,1,257),(257,32,1),(3,17,99)):
            with self.subTest(q=q,c=c,r=r):
                self.assertEqual(self.estimate(q,c,r).envelopes,24*q+33*c+33*r-18)
                self.assertEqual(self.prefix(c,r).total_elements,9*(c*c+r*r))

    def test_linear_signature_increments(self):
        base=self.estimate(3,3,3).envelopes
        self.assertEqual(self.estimate(4,3,3).envelopes-base,24)
        self.assertEqual(self.estimate(3,4,3).envelopes-base,33)
        self.assertEqual(self.estimate(3,3,4).envelopes-base,33)

    def test_prefix_model_against_explicit_sum(self):
        for n in range(1,258):
            with self.subTest(n=n):
                expected=9*sum(i+i-1 for i in range(1,n+1))
                self.assertEqual(self.prefix(n,1).custody_elements,expected)
                self.assertEqual(self.prefix(1,n).registry_elements,expected)

    def test_prefix_quadratic_increment(self):
        for n in range(1,257):
            self.assertEqual(self.prefix(n+1,1).total_elements-
                self.prefix(n,1).total_elements,9*(2*n+1))

    def test_invalid_quarantine_count(self):
        for bad in (0,1,-1,258,True,False,2.0,"3",None):
            with self.subTest(bad=bad),self.assertRaises(ValueError):
                self.estimate(bad,3,3)

    def test_invalid_custody_and_registry_count(self):
        for bad in (0,-1,258,True,False,1.0,"3",None):
            for c,r in ((bad,3),(3,bad)):
                with self.subTest(c=c,r=r):
                    with self.assertRaises(ValueError):
                        self.estimate(3,c,r)
                    with self.assertRaises(ValueError):
                        self.prefix(c,r)

    def test_immutable_results(self):
        with self.assertRaises(FrozenInstanceError):
            self.estimate(3,3,3).registry_generations=4
        with self.assertRaises(FrozenInstanceError):
            self.prefix(3,3).registry_elements=0

    def test_execution_permanently_denied(self):
        self.assertFalse(signatures.execution_permitted())
        self.assertFalse(prefixes.execution_permitted())
