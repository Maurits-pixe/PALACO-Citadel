import base64
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_visitcard_v146_runtime_admission as runtime_fixture
import test_visitcard_v150_git_object_proof as git_fixture
import visitcard_v142_runtime_attestation as rt
import visitcard_v147_source_provenance as src
import visitcard_v151_source_admission as current
import visitcard_v182_recovery_quarantine as quarantine
import visitcard_v192_rotated_quarantine_checkpoint as qcp
import visitcard_v196_succession_publication as qpub
import visitcard_v200_external_custody as external_custody
import visitcard_v204_external_custody_registry as custody_registry
import visitcard_v215_rotated_custody_checkpoint as custody_checkpoint
import visitcard_v220_checkpoint_publication as checkpoint_publication
import visitcard_v224_publication_custody as publication_custody
import visitcard_v228_publication_custody_registry as publication_registry
import visitcard_v235_publication_registry_succession as publication_registry_succession
import visitcard_v237_rotated_publication_registry_checkpoint as publication_registry_checkpoint
import visitcard_v241_registry_checkpoint_publication as registry_checkpoint_publication
import visitcard_v245_registry_publication_custody as registry_publication_custody
import visitcard_v213_checkpoint_succession as checkpoint_succession
from visitcard_v173_state_transition import roster as quarantine_roster
import visitcard_v171_external_activation_state as state
import visitcard_v151_source_binding as binding
import visitcard_v118_quarantine_gate as custody
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class SourceAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.r=runtime_fixture.RuntimeAdmissionTests("test_authentic_runtime_admits")
        self.r.setUp()
        self.addCleanup(self.r.doCleanups)
        quarantine.initialize(self.r.f.db,identity=self.r.f.identity)
        self.quarantine_pin=_digest([])
        self.quarantine_private={n:Ed25519PrivateKey.generate() for n in ('qcp-a','qcp-b')}
        self.quarantine_keys={n:k.public_key().public_bytes_raw() for n,k in self.quarantine_private.items()}
        self.publication_private={n:Ed25519PrivateKey.generate() for n in ("qpub-a","qpub-b")}
        self.publication_keys={n:k.public_key().public_bytes_raw() for n,k in self.publication_private.items()}
        self.observer_private_a={n:Ed25519PrivateKey.generate() for n in ("qobs-a1","qobs-a2")}
        self.observer_private_b={n:Ed25519PrivateKey.generate() for n in ("qobs-b1","qobs-b2")}
        self.registry_publication_observer_private_a={n:Ed25519PrivateKey.generate() for n in ("registry-publication-obs-a1","registry-publication-obs-a2")}
        self.registry_publication_observer_private_b={n:Ed25519PrivateKey.generate() for n in ("registry-publication-obs-b1","registry-publication-obs-b2")}
        self.registry_checkpoint_publication_private={n:Ed25519PrivateKey.generate() for n in ("registry-checkpoint-publication-a","registry-checkpoint-publication-b")}
        self.publication_registry_checkpoint_private={n:Ed25519PrivateKey.generate() for n in ("publication-registry-cp-a","publication-registry-cp-b")}
        self.checkpoint_private={n:Ed25519PrivateKey.generate() for n in ('registry-cp-a','registry-cp-b')}
        self.checkpoint_publication_private={n:Ed25519PrivateKey.generate() for n in ("registry-pub-a","registry-pub-b")}
        self.publication_observer_private_a={n:Ed25519PrivateKey.generate() for n in ("registry-obs-a1","registry-obs-a2")}
        self.publication_observer_private_b={n:Ed25519PrivateKey.generate() for n in ("registry-obs-b1","registry-obs-b2")}
        custody_registry.initialize(self.r.f.db,identity=self.r.f.identity)
        publication_registry.initialize(self.r.f.db,identity=self.r.f.identity)
        self.sign_quarantine()
        self.g=git_fixture.GitObjectProofTests("test_valid_independent_git_objects")
        self.g.setUp()
        self.r.config["files"]={n:self.g.files[n] for n in rt.REQUIRED}
        self.r.sign()
        self.private={n:Ed25519PrivateKey.generate() for n in ("source-a","source-b")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.evidence=dict(commit_sha=self.g.commit_id,expected_commit_sha=self.g.commit_id,
            commit_bytes=self.g.commit,trees=self.g.trees,files=self.g.files,
            witness_keys=self.keys)
        self.sign()
        self.state_private={n:Ed25519PrivateKey.generate() for n in ("state-a","state-b")}
        self.state_keys={n:k.public_key().public_bytes_raw() for n,k in self.state_private.items()}
        hw=self.r.f.f.f.highwater
        p=state.subject(identity=self.r.f.identity,marker_pin=self.r.f.config["pin"],
            highwater_pin=hw["pinned_checkpoint_sha256"],count=len(hw["history"]),state="BOOTSTRAP")
        env={"payload":p,"signatures":{n:base64.urlsafe_b64encode(
            k.sign(state.DOMAIN+n.encode()+b"\x00"+_canonical(p))).rstrip(b"=").decode()
            for n,k in self.state_private.items()}}
        self.external_state_config=dict(external_state=env,expected_state_sha256=_digest(env),
            state_keys=self.state_keys)

    def sign_quarantine(self):
        p=qcp.subject(identity=self.r.f.identity,marker_pin=self.r.f.config["pin"],history=[],generation=0,succession_prefix=[],witness_keys=self.quarantine_keys)
        env={"payload":p,"signatures":{n:base64.urlsafe_b64encode(
            k.sign(qcp.DOMAIN+n.encode()+b"\x00"+_canonical(p))).rstrip(b"=").decode()
            for n,k in self.quarantine_private.items()}}
        self.quarantine_checkpoint_config=dict(history=[],previous_history=[],
            checkpoint=env,expected_checkpoint_sha256=_digest(env),
            previous_checkpoint=env,expected_previous_sha256=_digest(env),
            previous_generation=0,succession_config=dict(initial_keys=self.quarantine_keys,
                expected_initial_roster_sha256=quarantine_roster(self.quarantine_keys),
                history=[],previous_history=[],expected_history_sha256=_digest([]),
                expected_previous_history_sha256=_digest([]),
                expected_current_roster_sha256=quarantine_roster(self.quarantine_keys)))

        self.sign_quarantine_publication(self.quarantine_checkpoint_config)

    def sign_quarantine_publication(self,config):
        p=qpub.subject(identity=self.r.f.identity,marker_pin=self.r.f.config["pin"],
            generation=0,succession_prefix=[],checkpoint_pin=config["expected_checkpoint_sha256"],
            previous_receipt_pin=qpub.GENESIS,publication_keys=self.publication_keys)
        env={"payload":p,"signatures":{n:base64.urlsafe_b64encode(
            k.sign(qpub.DOMAIN+n.encode()+b"\x00"+_canonical(p))).rstrip(b"=").decode()
            for n,k in self.publication_private.items()}}
        receipts=[env]
        self.succession_publication_config=dict(receipts=receipts,
            expected_receipts_sha256=_digest(receipts),previous_receipts=receipts,
            expected_previous_receipts_sha256=_digest(receipts),publication_keys=self.publication_keys,
            expected_publication_roster_sha256=quarantine_roster(self.publication_keys))

        self.external_custody_config=self.build_external_custody(config,self.succession_publication_config)
        self.custody_registry_config=self.register_custody(config,self.succession_publication_config,self.external_custody_config)

    def register_custody(self,config,publication,custody):
        db=self.r.f.db
        identity=self.r.f.identity
        marker=self.r.f.config["pin"]
        db.execute("BEGIN")
        try:
            history=custody_registry.read_history(db,identity)
        finally:
            db.rollback()
        pub=dict(checkpoint_config=config,**publication)
        previous=history[-1]["entry_sha256"] if history else custody_registry.GENESIS
        item=custody_registry.entry_subject(identity=identity,marker_pin=marker,
            publication_config=pub,expected_a_sha256=custody["expected_a_sha256"],
            expected_b_sha256=custody["expected_b_sha256"],previous_entry_sha256=previous)
        after=history+[item]
        result=custody_registry.record(db=db,identity=identity,marker_pin=marker,
            expected_history_sha256=_digest(history),expected_end_sha256=previous,
            expected_next_history_sha256=_digest(after),expected_next_end_sha256=item["entry_sha256"],
            publication_config=pub,**custody)
        self.assertEqual(result,(True,"CUSTODY_RECEIPTS_RECORDED_HOLD"))
        self.custody_checkpoint_config=self.build_custody_checkpoints(after)
        self.checkpoint_publication_config=self.build_checkpoint_publication(self.custody_checkpoint_config)
        self.publication_custody_config=self.build_publication_custody(self.custody_checkpoint_config,self.checkpoint_publication_config)
        self.publication_registry_config=None
        self.publication_registry_checkpoint_config=None
        self.registry_checkpoint_publication_config=None
        self.registry_publication_custody_config=None
        pub_config=dict(checkpoint_config=dict(expected_history_sha256=_digest(after),
            expected_end_sha256=item["entry_sha256"],**self.custody_checkpoint_config),
            **self.checkpoint_publication_config)
        self.publication_registry_config=self.register_publication_custody(pub_config)

        return dict(expected_history_sha256=_digest(after),expected_end_sha256=item["entry_sha256"])

    def register_publication_custody(self,publication):
        db=self.r.f.db
        identity=self.r.f.identity
        marker=self.r.f.config["pin"]
        db.execute("BEGIN")
        try:
            history=publication_registry.read_history(db,identity)
        finally:
            db.rollback()
        previous=history[-1]["entry_sha256"] if history else publication_registry.GENESIS
        config=self.publication_custody_config
        item=publication_registry.entry_subject(identity=identity,marker_pin=marker,
            publication_config=publication,expected_a_sha256=config["expected_a_sha256"],
            expected_b_sha256=config["expected_b_sha256"],previous_entry_sha256=previous)
        after=history+[item]
        result=publication_registry.record(db=db,identity=identity,marker_pin=marker,
            expected_history_sha256=_digest(history),expected_end_sha256=previous,
            expected_next_history_sha256=_digest(after),expected_next_end_sha256=item["entry_sha256"],
            publication_config=publication,reserved_names=(),reserved_public_keys=(),**config)
        # Negative fixtures intentionally violate nested trust contracts. Do not
        # fabricate an index entry for evidence that failed verification.
        if result!=(True,"PUBLICATION_CUSTODY_RECEIPTS_RECORDED_HOLD"):
            return None
        self.publication_registry_checkpoint_config=self.build_publication_registry_checkpoints(after)
        self.registry_checkpoint_publication_config=self.build_registry_checkpoint_publication(self.publication_registry_checkpoint_config)
        self.registry_publication_custody_config=self.build_registry_publication_custody()
        return dict(expected_history_sha256=_digest(after),expected_end_sha256=item["entry_sha256"])

    def build_registry_publication_custody(self):
        def sign(observer,private,domain):
            keys={n:k.public_key().public_bytes_raw() for n,k in private.items()}
            p=registry_publication_custody.subject(identity=self.r.f.identity,
                marker_pin=self.r.f.config["pin"],
                receipts=self.registry_checkpoint_publication_config["receipts"],
                checkpoints=self.publication_registry_checkpoint_config["checkpoints"],
                observer=observer,observer_keys=keys)
            env={"payload":p,"signatures":{n:base64.urlsafe_b64encode(
                k.sign(domain+n.encode()+b"\x00"+_canonical(p))).rstrip(b"=").decode()
                for n,k in private.items()}}
            return env,keys
        a,ka=sign("A",self.registry_publication_observer_private_a,registry_publication_custody.DOMAIN_A)
        b,kb=sign("B",self.registry_publication_observer_private_b,registry_publication_custody.DOMAIN_B)
        return dict(observer_a=a,observer_b=b,expected_a_sha256=_digest(a),
            expected_b_sha256=_digest(b),keys_a=ka,keys_b=kb,
            expected_roster_a_sha256=quarantine_roster(ka),expected_roster_b_sha256=quarantine_roster(kb))

    def build_registry_checkpoint_publication(self,config):
        private=self.registry_checkpoint_publication_private
        keys={n:k.public_key().public_bytes_raw() for n,k in private.items()}
        receipts=[]
        previous=registry_checkpoint_publication.GENESIS
        for g,cp in enumerate(config["checkpoints"]):
            p=registry_checkpoint_publication.subject(identity=self.r.f.identity,
                marker_pin=self.r.f.config["pin"],generation=g,checkpoint=cp,
                previous_receipt_pin=previous,publication_keys=keys)
            env={"payload":p,"signatures":{n:base64.urlsafe_b64encode(
                k.sign(registry_checkpoint_publication.DOMAIN+n.encode()+b"\x00"+
                    _canonical(p))).rstrip(b"=").decode() for n,k in private.items()}}
            receipts.append(env)
            previous=_digest(env)
        return dict(receipts=receipts,expected_receipts_sha256=_digest(receipts),
            trusted_receipt_sha256=_digest(receipts[0]),minimum_count=1,
            publication_keys=keys,expected_publication_roster_sha256=quarantine_roster(keys))

    def build_publication_registry_checkpoints(self,history):
        if not hasattr(self,"publication_registry_checkpoint_rotations"):
            self.publication_registry_checkpoint_rotations={}
        groups=[self.publication_registry_checkpoint_private]
        for g in range(1,len(history)):
            if g not in self.publication_registry_checkpoint_rotations:
                self.publication_registry_checkpoint_rotations[g]={f"publication-registry-cp-{g}-{n}":Ed25519PrivateKey.generate()
                    for n in ("a","b")}
            groups.append(self.publication_registry_checkpoint_rotations[g])
        def public(private):
            return {n:k.public_key().public_bytes_raw() for n,k in private.items()}
        def sign(p,domain,private):
            return {"payload":p,"signatures":{name:base64.urlsafe_b64encode(
                k.sign(domain+name.encode()+b"\x00"+_canonical(p))).rstrip(b"=").decode()
                for name,k in private.items()}}
        lineage=[]
        previous=publication_registry_succession.GENESIS
        identity=self.r.f.identity
        marker=self.r.f.config["pin"]
        for g in range(1,len(groups)):
            p=publication_registry_succession.subject(identity=identity,marker_pin=marker,
                generation=g,previous_pin=previous,old_keys=public(groups[g-1]),new_keys=public(groups[g]))
            event=dict(outgoing=sign(p,publication_registry_succession.OUT_DOMAIN,groups[g-1]),
                incoming=sign(p,publication_registry_succession.IN_DOMAIN,groups[g]))
            lineage.append(event)
            previous=_digest(event)
        chain=[]
        previous=publication_registry_checkpoint.GENESIS
        for g,private in enumerate(groups):
            p=publication_registry_checkpoint.subject(identity=identity,marker_pin=marker,
                history=history[:g+1],succession_prefix=lineage[:g],
                previous_checkpoint_pin=previous,witness_keys=public(private))
            env=sign(p,publication_registry_checkpoint.DOMAIN,private)
            chain.append(env)
            previous=_digest(env)
        return dict(checkpoints=chain,expected_checkpoint_sha256=previous,
            trusted_checkpoint_sha256=_digest(chain[0]),minimum_count=1,
            succession_config=dict(initial_keys=public(groups[0]),
                expected_initial_roster_sha256=quarantine_roster(public(groups[0])),
                history=lineage,previous_history=[],expected_history_sha256=_digest(lineage),
                expected_previous_history_sha256=_digest([]),
                expected_current_roster_sha256=quarantine_roster(public(groups[-1]))))


    def build_custody_checkpoints(self,history):
        if not hasattr(self,"checkpoint_rotations"):
            self.checkpoint_rotations={}
        groups=[self.checkpoint_private]
        for g in range(1,len(history)):
            if g not in self.checkpoint_rotations:
                self.checkpoint_rotations[g]={f"registry-cp-{g}-{n}":Ed25519PrivateKey.generate()
                    for n in ("a","b")}
            groups.append(self.checkpoint_rotations[g])
        def public(private):
            return {n:k.public_key().public_bytes_raw() for n,k in private.items()}
        def sign(p,domain,private):
            return {"payload":p,"signatures":{name:base64.urlsafe_b64encode(
                k.sign(domain+name.encode()+b"\x00"+_canonical(p))).rstrip(b"=").decode()
                for name,k in private.items()}}
        lineage=[]
        previous=checkpoint_succession.GENESIS
        identity=self.r.f.identity
        marker=self.r.f.config["pin"]
        for g in range(1,len(groups)):
            p=checkpoint_succession.subject(identity=identity,marker_pin=marker,
                generation=g,previous_pin=previous,old_keys=public(groups[g-1]),new_keys=public(groups[g]))
            event=dict(outgoing=sign(p,checkpoint_succession.OUT_DOMAIN,groups[g-1]),
                incoming=sign(p,checkpoint_succession.IN_DOMAIN,groups[g]))
            lineage.append(event)
            previous=_digest(event)
        chain=[]
        previous=custody_checkpoint.GENESIS
        for g,private in enumerate(groups):
            p=custody_checkpoint.subject(identity=identity,marker_pin=marker,
                history=history[:g+1],succession_prefix=lineage[:g],
                previous_checkpoint_pin=previous,witness_keys=public(private))
            env=sign(p,custody_checkpoint.DOMAIN,private)
            chain.append(env)
            previous=_digest(env)
        return dict(checkpoints=chain,expected_checkpoint_sha256=previous,
            trusted_checkpoint_sha256=_digest(chain[0]),minimum_count=1,
            succession_config=dict(initial_keys=public(groups[0]),
                expected_initial_roster_sha256=quarantine_roster(public(groups[0])),
                history=lineage,previous_history=[],expected_history_sha256=_digest(lineage),
                expected_previous_history_sha256=_digest([]),
                expected_current_roster_sha256=quarantine_roster(public(groups[-1]))))

    def build_checkpoint_publication(self,config):
        private=self.checkpoint_publication_private
        keys={n:k.public_key().public_bytes_raw() for n,k in private.items()}
        receipts=[]
        previous=checkpoint_publication.GENESIS
        for g,cp in enumerate(config["checkpoints"]):
            p=checkpoint_publication.subject(identity=self.r.f.identity,
                marker_pin=self.r.f.config["pin"],generation=g,checkpoint=cp,
                previous_receipt_pin=previous,publication_keys=keys)
            env={"payload":p,"signatures":{n:base64.urlsafe_b64encode(
                k.sign(checkpoint_publication.DOMAIN+n.encode()+b"\x00"+_canonical(p))).rstrip(b"=").decode()
                for n,k in private.items()}}
            receipts.append(env)
            previous=_digest(env)
        minimum=config["minimum_count"]
        return dict(receipts=receipts,expected_receipts_sha256=_digest(receipts),
            trusted_receipt_sha256=_digest(receipts[minimum-1]),minimum_count=minimum,
            publication_keys=keys,expected_publication_roster_sha256=quarantine_roster(keys))

    def build_publication_custody(self,config,publication):
        result={}
        for observer,private,domain,suffix in (
                ("A",self.publication_observer_private_a,publication_custody.DOMAIN_A,"a"),
                ("B",self.publication_observer_private_b,publication_custody.DOMAIN_B,"b")):
            keys={n:k.public_key().public_bytes_raw() for n,k in private.items()}
            p=publication_custody.subject(identity=self.r.f.identity,
                marker_pin=self.r.f.config["pin"],receipts=publication["receipts"],
                checkpoints=config["checkpoints"],observer=observer,observer_keys=keys)
            env={"payload":p,"signatures":{n:base64.urlsafe_b64encode(
                k.sign(domain+n.encode()+b"\x00"+_canonical(p))).rstrip(b"=").decode()
                for n,k in private.items()}}
            result["observer_"+suffix]=env
            result["keys_"+suffix]=keys
            result["expected_"+suffix+"_sha256"]=_digest(env)
            result["expected_roster_"+suffix+"_sha256"]=quarantine_roster(keys)
        return result

    def build_external_custody(self,config,publication):
        lineage=config["succession_config"]
        common=dict(identity=self.r.f.identity,marker_pin=self.r.f.config["pin"],
            generation=len(lineage["history"]),succession_pin=lineage["expected_history_sha256"],
            publication_pin=publication["expected_receipts_sha256"],
            checkpoint_pin=config["expected_checkpoint_sha256"])
        result={}
        for observer,private,domain,suffix in (
                ("A",self.observer_private_a,external_custody.DOMAIN_A,"a"),
                ("B",self.observer_private_b,external_custody.DOMAIN_B,"b")):
            keys={n:k.public_key().public_bytes_raw() for n,k in private.items()}
            p=external_custody.subject(**common,observer=observer,observer_keys=keys)
            env={"payload":p,"signatures":{n:base64.urlsafe_b64encode(
                k.sign(domain+n.encode()+b"\x00"+_canonical(p))).rstrip(b"=").decode()
                for n,k in private.items()}}
            result["observer_"+suffix]=env
            result["keys_"+suffix]=keys
            result["expected_"+suffix+"_sha256"]=_digest(env)
            result["expected_roster_"+suffix+"_sha256"]=quarantine_roster(keys)
        return result

    def sign(self):
        p=src.subject(identity=self.r.f.identity,marker_pin=self.r.f.config["pin"],
            release_pin=self.r.config["release_sha256"],
            commit_sha=self.evidence["commit_sha"],files=self.evidence["files"])
        env={"payload":p,"signatures":{
            n:base64.urlsafe_b64encode(k.sign(src.DOMAIN+n.encode()+b"\x00"+
                _canonical(p))).rstrip(b"=").decode() for n,k in self.private.items()}}
        self.evidence.update(attestation=env,pinned_attestation_sha256=_digest(env))

    def verify(self,side_effect=None,**changes):
        f=self.r.f
        args=dict(f.f.base.f.args,highwater=f.f.f.highwater,
            publication_admission=f.f.admission,admission_marker=f.config,
            runtime_attestation=self.r.config,source_evidence=self.evidence,
            external_state_config=self.external_state_config,
            quarantine_history_sha256=self.quarantine_pin,
            quarantine_checkpoint_config=self.quarantine_checkpoint_config,
            succession_publication_config=self.succession_publication_config,
            external_custody_config=self.external_custody_config,
            custody_registry_config=self.custody_registry_config,
            custody_checkpoint_config=self.custody_checkpoint_config,
            checkpoint_publication_config=self.checkpoint_publication_config,
            publication_custody_config=self.publication_custody_config,
            publication_registry_config=self.publication_registry_config,
            publication_registry_checkpoint_config=self.publication_registry_checkpoint_config,
            registry_checkpoint_publication_config=self.registry_checkpoint_publication_config,
            registry_publication_custody_config=self.registry_publication_custody_config)
        args.update(changes)
        with patch.object(custody,"verify_rotated_attested_replay",
                return_value=(True,"TEST_REPLAY"),side_effect=side_effect):
            return current.verify_source_admitted_publication(**args)

    def unchanged(self):
        self.assertEqual(self.r.f.f.counts(),(1,1,1))
        self.assertFalse(self.r.f.db.in_transaction)

    def test_authentic_source_admission(self):
        self.assertEqual(self.verify(),(True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
        self.assertEqual(self.r.f.f.counts(),(2,2,1))

    def test_missing_source_evidence(self):
        self.assertEqual(self.verify(source_evidence={}),
            (False,"SOURCE_EVIDENCE_CONFIGURATION_INVALID"))
        self.unchanged()

    def test_runtime_source_divergence(self):
        self.r.config["files"][rt.REQUIRED[0]]+=b"# changed\n"
        self.r.sign()
        self.assertEqual(self.verify(),(False,"SOURCE_RUNTIME_BYTES_DIVERGENCE"))
        self.unchanged()

    def test_commit_anchor_divergence(self):
        self.evidence["expected_commit_sha"]="0"*40
        self.assertEqual(self.verify(),(False,"SOURCE_COMMIT_PIN_MISMATCH"))
        self.unchanged()

    def test_commit_object_mutation(self):
        self.evidence["commit_bytes"]+=b"!"
        self.assertEqual(self.verify(),(False,"GIT_COMMIT_OBJECT_MISMATCH"))
        self.unchanged()

    def test_signed_transitive_mutation_without_git_change(self):
        self.evidence["files"]["visitcard_fixture.py"]=b"value=3\n"
        self.sign()
        self.assertEqual(self.verify(),(False,"GIT_SOURCE_BLOB_MISMATCH"))
        self.unchanged()

    def test_runtime_witness_reuse(self):
        self.private=self.r.private
        self.evidence["witness_keys"]=self.r.keys
        self.sign()
        self.assertEqual(self.verify(),(False,"SOURCE_RUNTIME_WITNESS_REUSE"))
        self.unchanged()

    def test_source_signature_mutation(self):
        env=self.evidence["attestation"]
        env["signatures"]["source-a"]=env["signatures"]["source-b"]
        self.evidence["pinned_attestation_sha256"]=_digest(env)
        self.assertFalse(self.verify()[0])
        self.unchanged()

    def test_git_mutation_during_replay(self):
        def replay(**kwargs):
            self.evidence["commit_bytes"]+=b"!"
            return True,"TEST_REPLAY"
        self.assertEqual(self.verify(side_effect=replay),(False,"GIT_COMMIT_OBJECT_MISMATCH"))
        self.unchanged()

    def test_all_six_legacy_routes_denied(self):
        self.r.test_all_five_legacy_routes_denied()
        self.assertEqual(self.r.verify(),(False,"LEGACY_SOURCE_ROUTE_DISABLED"))
        self.unchanged()

    def test_runtime_mutation_during_replay(self):
        def replay(**kwargs):
            self.r.config["files"][rt.REQUIRED[0]]+=b"# changed\n"
            return True,"TEST_REPLAY"
        self.assertEqual(self.verify(side_effect=replay),(False,"RUNTIME_ATTESTATION_MISMATCH"))
        self.unchanged()

    def test_missing_external_state_denied(self):
        self.assertEqual(self.verify(external_state_config=None),
            (False,"EXTERNAL_ACTIVATION_STATE_REQUIRED"))
        self.unchanged()

    def test_wrong_external_state_pin_denied(self):
        self.external_state_config["expected_state_sha256"]="0"*64
        self.assertEqual(self.verify(),(False,"EXTERNAL_ACTIVATION_STATE_REQUIRED_OR_DIVERGENT"))
        self.unchanged()

    def test_bootstrap_state_mutation_during_replay(self):
        def replay(**kwargs):
            self.external_state_config["expected_state_sha256"]="0"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.verify(side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_execution_denied(self):
        self.assertFalse(current.execution_permitted())
        self.assertFalse(binding.execution_permitted())
