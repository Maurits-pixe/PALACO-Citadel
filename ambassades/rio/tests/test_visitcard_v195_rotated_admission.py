"""Real rotated quarantine evidence at the central write boundary."""
import copy
import visitcard_v204_external_custody_registry as registry
import visitcard_v228_publication_custody_registry as publication_registry
import unittest
from unittest.mock import patch
import test_visitcard_v152_source_admission as fixture
import test_visitcard_v191_quarantine_succession as signing
import visitcard_v190_quarantine_succession as succession
import visitcard_v196_succession_publication as publication
import visitcard_v192_rotated_quarantine_checkpoint as checkpoint
import visitcard_v151_source_admission as admission
from visitcard_v173_state_transition import roster
from visitcard_v74_trusted_time import _digest

class RotatedAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SourceAdmissionTests("test_authentic_source_admission")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.s=signing.QuarantineSuccessionTests("test_authentic_two_generation_succession")
        self.s.setUp()
        self.s.identity=self.f.r.f.identity
        self.s.marker=self.f.r.f.config["pin"]
        self.db=self.f.r.f.db
        self.build()

    def build(self):
        s=self.s
        first=s.event(1,succession.GENESIS,s.initial,s.second)
        second=s.event(2,_digest(first),s.second,s.third)
        lineage=[first,second]
        initial=s.public(s.initial)
        current=s.public(s.third)
        cfg=dict(initial_keys=initial,expected_initial_roster_sha256=roster(initial),
            history=lineage,previous_history=[first],
            expected_history_sha256=_digest(lineage),
            expected_previous_history_sha256=_digest([first]),
            expected_current_roster_sha256=roster(current))
        def envelope(g,private):
            p=checkpoint.subject(identity=s.identity,marker_pin=s.marker,history=[],
                generation=g,succession_prefix=lineage[:g],witness_keys=s.public(private))
            return s.envelope(p,checkpoint.DOMAIN,private)
        old=envelope(1,s.second)
        new=envelope(2,s.third)
        self.config=dict(history=[],previous_history=[],checkpoint=new,
            expected_checkpoint_sha256=_digest(new),previous_checkpoint=old,
            expected_previous_sha256=_digest(old),previous_generation=1,succession_config=cfg)

        genesis=envelope(0,s.initial)
        pins=[_digest(genesis),_digest(old),_digest(new)]
        receipts=[]
        previous=publication.GENESIS
        for g,pin in enumerate(pins):
            p=publication.subject(identity=s.identity,marker_pin=s.marker,generation=g,
                succession_prefix=lineage[:g],checkpoint_pin=pin,
                previous_receipt_pin=previous,publication_keys=self.f.publication_keys)
            env=s.envelope(p,publication.DOMAIN,self.f.publication_private)
            receipts.append(env)
            previous=_digest(env)
        self.pub_config=dict(receipts=receipts,previous_receipts=receipts[:2],
            expected_receipts_sha256=_digest(receipts),
            expected_previous_receipts_sha256=_digest(receipts[:2]),
            publication_keys=self.f.publication_keys,
            expected_publication_roster_sha256=roster(self.f.publication_keys))

        self.custody_config=self.f.build_external_custody(self.config,self.pub_config)
        # Each build is an isolated synthetic history, including deliberate
        # key-conflict variants. Reset only the disposable fixture database.
        self.db.execute("DROP TABLE IF EXISTS main.rio_v204_external_custody")
        self.db.commit()
        registry.initialize(self.db,identity=s.identity)
        self.db.execute("DROP TABLE IF EXISTS main.rio_v228_publication_custody")
        publication_registry.initialize(self.db,identity=s.identity)
        self.registry_configs=[]
        for g in range(3):
            prev=max(0,g-1)
            prefix=lineage[:g]
            keys=s.public([s.initial,s.second,s.third][g])
            cp=dict(history=[],previous_history=[],checkpoint=envelope(g,[s.initial,s.second,s.third][g]),
                expected_checkpoint_sha256=pins[g],
                previous_checkpoint=envelope(prev,[s.initial,s.second,s.third][prev]),
                expected_previous_sha256=pins[prev],previous_generation=prev,
                succession_config=dict(initial_keys=initial,expected_initial_roster_sha256=roster(initial),
                    history=prefix,previous_history=prefix[:prev],
                    expected_history_sha256=_digest(prefix),
                    expected_previous_history_sha256=_digest(prefix[:prev]),
                    expected_current_roster_sha256=roster(keys)))
            pub=dict(self.pub_config,receipts=receipts[:g+1],previous_receipts=receipts[:prev+1],
                expected_receipts_sha256=_digest(receipts[:g+1]),
                expected_previous_receipts_sha256=_digest(receipts[:prev+1]))
            custody=self.f.build_external_custody(cp,pub)
            self.registry_configs.append((cp,pub,custody))
        # Deliberately conflicting quarantine/publication observer keys fail
        # before the registry gate; keep those negative fixtures unregistered.
        for cp,pub,custody in self.registry_configs:
            from visitcard_v200_external_custody import inspect
            if not inspect(db=self.db,identity=s.identity,marker_pin=s.marker,
                    publication_config=dict(checkpoint_config=cp,**pub),**custody)[0]:
                self.registry_config=None
                break
            self.registry_config=self.f.register_custody(cp,pub,custody)

    def verify(self,**changes):
        args=dict(quarantine_checkpoint_config=self.config,succession_publication_config=self.pub_config,
            external_custody_config=self.custody_config,custody_registry_config=self.registry_config)
        args.update(changes)
        return self.f.verify(**args)

    def unchanged(self):
        self.f.unchanged()
        self.assertEqual(self.db.execute("SELECT count(*) FROM main.rio_v182_recovery_quarantine").fetchone(),(0,))
        self.assertEqual(self.db.execute("SELECT count(*) FROM main.sqlite_schema WHERE name='rio_v163_evidence'").fetchone(),(0,))

    def test_two_rotations_admit(self):
        with patch.object(admission,"verify_quarantine_checkpoint",
                wraps=admission.verify_quarantine_checkpoint) as verifier:
            self.assertEqual(self.verify(),(True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            self.assertEqual(verifier.call_count,3)
        self.assertEqual(self.f.r.f.f.counts(),(2,2,1))
        self.assertFalse(self.db.in_transaction)

    def test_retired_source_key_under_new_name(self):
        self.s.initial["initial-a"]=self.f.private["source-a"]
        self.build()
        self.assertEqual(self.verify(),(False,"QUARANTINE_CHECKPOINT_WITNESS_REUSE"))
        self.unchanged()

    def test_retired_state_name_with_fresh_key(self):
        self.s.second["state-a"]=self.s.second.pop("second-a")
        self.build()
        self.assertEqual(self.verify(),(False,"QUARANTINE_CHECKPOINT_WITNESS_REUSE"))
        self.unchanged()

    def test_legacy_fixed_roster_configuration_denied(self):
        cfg=dict(self.config)
        del cfg["succession_config"]
        del cfg["previous_generation"]
        cfg["witness_keys"]=self.s.public(self.s.third)
        self.assertEqual(self.f.verify(quarantine_checkpoint_config=cfg),
            (False,"SIGNED_QUARANTINE_CHECKPOINT_REQUIRED"))
        self.unchanged()

    def test_stale_successor_checkpoint_denied(self):
        self.config["checkpoint"]=self.config["previous_checkpoint"]
        self.config["expected_checkpoint_sha256"]=_digest(self.config["checkpoint"])
        self.assertFalse(self.verify()[0])
        self.unchanged()

    def test_succession_mutation_during_replay(self):
        def replay(**kwargs):
            self.config["succession_config"]["expected_history_sha256"]="0"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.verify(side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_succession_mutation_after_journal(self):
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.config["succession_config"]["history"].pop()
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.verify(),(False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_forged_rotation_even_with_recomputed_history_pin(self):
        cfg=self.config["succession_config"]
        sig=cfg["history"][1]["incoming"]["signatures"]
        sig["third-a"]=sig["third-b"]
        cfg["expected_history_sha256"]=_digest(cfg["history"])
        self.assertFalse(self.verify()[0])
        self.unchanged()

    def test_execution_denied(self):
        self.assertFalse(admission.execution_permitted())
