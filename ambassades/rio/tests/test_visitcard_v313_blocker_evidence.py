"""Real audit ledger and independent external evidence candidate attestations."""
import unittest
from unittest.mock import patch
import test_visitcard_v312_governance_ledger as prior
import test_visitcard_v310_authority_succession as helpers
import test_visitcard_v308_recovery_succession as public
import visitcard_v313_blocker_evidence as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


class BlockerEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.GovernanceLedgerTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        a,head=self.f.store()
        self.source=self.f.params(a,head)
        self.source.pop("db")
        self.attestors=helpers.pair("external313")
        self.checkpoint=helpers.pair("evidence-checkpoint313")

    def params(self,blockers=None,claim_changes=None,**changes):
        if blockers is None:
            blockers=candidate.BLOCKERS
        ak,ck=public.public(self.attestors),public.public(self.checkpoint)
        common=dict(federation_id=self.source["config"]["ledger"]["federation_id"],
            audit_pin=self.source["expected_audit_sha256"],ledger_head=self.source["expected_head"],
            ledger_checkpoint_pin=self.source["expected_checkpoint_sha256"])
        evidence={}
        for b in blockers:
            data=("synthetic candidate only: "+b).encode()
            p=candidate.evidence_subject(**common,blocker=b,evidence_pin=_hash(data),
                evidence_size=len(data),attestor_keys=ak)
            p.update(claim_changes or {})
            raw=_canonical(sign(p,self.attestors,candidate.DOMAIN))
            evidence[b]=(data,_hash(data),raw,_hash(raw))
        entries=tuple(sorted((b,item[1],item[3]) for b,item in evidence.items()))
        p=candidate.checkpoint_subject(**common,entries=entries,attestor_keys=ak,checkpoint_keys=ck)
        p.update(changes)
        raw=_canonical(sign(p,self.checkpoint,candidate.CHECKPOINT_DOMAIN))
        return dict(db=self.db,source=self.source,evidence=evidence,attestor_keys=ak,
            attestor_roster_pin=roster(ak),checkpoint_keys=ck,checkpoint_roster_pin=roster(ck),
            expected_set_sha256=candidate.set_pin(entries),checkpoint_raw=raw,
            expected_checkpoint_sha256=_hash(raw))

    def test_all_seven_candidates_do_not_release(self):
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))
        self.assertFalse(candidate.execution_permitted())

    def test_partial_and_empty_candidate_sets(self):
        for blockers in ((),candidate.BLOCKERS[:2]):
            self.assertEqual(candidate.inspect(**self.params(blockers)),(True,candidate.PASS))

    def test_forged_release_refused_even_when_signed(self):
        self.assertFalse(candidate.inspect(**self.params(production_ready=True,
            blockers=[],go13="GO",authorization="ALLOW"))[0])

    def test_forged_condition_status_refused(self):
        self.assertFalse(candidate.inspect(**self.params(
            conditions={b:"CLOSED" for b in candidate.BLOCKERS}))[0])

    def test_claim_bound_to_source_audit(self):
        self.assertFalse(candidate.inspect(**self.params(
            claim_changes={"audit_sha256":"f"*64}))[0])

    def test_modified_evidence_bytes(self):
        a=self.params()
        b=candidate.BLOCKERS[0]
        item=a["evidence"][b]
        a["evidence"][b]=(item[0]+b"x",*item[1:])
        self.assertFalse(candidate.inspect(**a)[0])

    def test_missing_attestation(self):
        a=self.params()
        a["evidence"].pop(candidate.BLOCKERS[0])
        self.assertFalse(candidate.inspect(**a)[0])

    def test_external_pins(self):
        a=self.params()
        for field in ("expected_set_sha256","expected_checkpoint_sha256",
                      "attestor_roster_pin","checkpoint_roster_pin"):
            self.assertFalse(candidate.inspect(**dict(a,**{field:"f"*64}))[0])

    def test_attestor_cannot_be_audit_ledger_witness(self):
        self.attestors=self.f.private
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_checkpoint_cannot_be_attestor(self):
        self.checkpoint=self.attestors
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_attestor_cannot_be_historical_tenant(self):
        self.attestors=self.f.f.historical_attestor()
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_deleted_source_audit(self):
        a=self.params()
        self.db.execute("DROP TRIGGER main.rio_v312_no_delete")
        self.db.execute("DELETE FROM main.rio_v312_governance_audits")
        self.db.commit()
        self.assertFalse(candidate.inspect(**a)[0])

    def test_evidence_capacity(self):
        a=self.params()
        with patch.object(candidate,"MAX_EVIDENCE",1):
            self.assertFalse(candidate.inspect(**a)[0])

    def test_readonly_and_caller_transaction(self):
        a=self.params()
        before=tuple(self.db.iterdump())
        self.assertEqual(candidate.inspect(**a),(True,candidate.PASS))
        self.assertEqual(tuple(self.db.iterdump()),before)
        self.db.execute("BEGIN")
        self.assertFalse(candidate.inspect(**a)[0])
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(candidate.verify_in_transaction(**a),(True,candidate.PASS))
        self.db.rollback()
