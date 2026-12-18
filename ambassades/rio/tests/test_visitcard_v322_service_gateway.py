"""Actual Unix socketpair IPC and signed request admission, no external listener."""
import os
import socket
import threading
import time
import unittest
import test_visitcard_v321_private_service as prior
import test_visitcard_v310_authority_succession as helpers
import test_visitcard_v308_recovery_succession as public
import visitcard_v320_exclusive_runtime as runtime
import visitcard_v319_runtime_enforcement as old
import visitcard_v322_service_gateway as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_v291_publication_history import _envelope
from visitcard_witness_enrollment import _canonical


class ServiceGatewayTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.PrivateServiceTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.service=self.f.signed()
        self.client=helpers.pair("client322")
        self.gateway=helpers.pair("gateway322")

    def args(self,**changes):
        a=dict(self.service)
        ck,gk=public.public(self.client),public.public(self.gateway)
        p=candidate.policy_subject(service_pin=a["expected_attestation_sha256"],
            activation_pin=a["expected_activation_sha256"],head=a["args"]["expected_head"],
            count=a["args"]["expected_count"],
            publication_head=a["args"]["config"]["publication"]["expected_head"],
            peer_uid=os.getuid(),peer_gid=os.getgid(),service_uid=os.geteuid(),
            client_keys=ck,gateway_keys=gk)
        p.update(changes)
        raw=_canonical(sign(p,self.gateway,candidate.DOMAIN))
        return dict(a,client_keys=ck,gateway_keys=gk,client_roster_pin=roster(ck),
            gateway_roster_pin=roster(gk),peer_uid=os.getuid(),peer_gid=os.getgid(),
            policy_raw=raw,expected_policy_sha256=_hash(raw))

    def exchange(self,a,operation="INSPECT",event=None,changes=None,signers=None):
        left,right=socket.socketpair()
        results=[]
        thread=threading.Thread(target=lambda:results.append(candidate.serve_one(conn=left,**a)))
        thread.start()
        try:
            d=time.monotonic()+15
            try:
                hello=_envelope(candidate._read(right,d),candidate.MAX_FRAME)
                p=candidate.request_subject(policy_pin=hello["policy_sha256"],
                    challenge=hello["challenge"],operation=operation,event=event)
                p.update(changes or {})
                raw=_canonical(sign(p,self.client if signers is None else signers,candidate.REQUEST))
                candidate._send(right,raw,d)
                # Status is a JSON array, not an envelope.
                import json
                response=json.loads(candidate._read(right,time.monotonic()+30))
            except (OSError,ValueError):
                response=None
        finally:
            right.close()
            thread.join(35)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(results),1)
        return results[0],response

    def event(self):
        raw=self.f.f.event()
        cfg=self.service["args"]
        p=runtime.permit_subject(activation_pin=self.f.f.pin,
            federation_id=cfg["config"]["publication"]["config"]["source"]["config"]["ledger"]["federation_id"],
            sequence=1,previous_head=old.ZERO,kind="ISSUE",event_pin=_hash(raw),
            publication_head=cfg["config"]["publication"]["expected_head"],writer_keys=cfg["writer_keys"])
        permit=_canonical(sign(p,self.f.f.writer,runtime.WRITE))
        return dict(kind="ISSUE",raw=raw.hex(),permit=permit.hex())

    def test_authenticated_inspection(self):
        result,response=self.exchange(self.args())
        self.assertEqual(result,(True,candidate.PASS,None))
        self.assertEqual(response,list(result))
        self.assertFalse(candidate.execution_permitted())

    def test_authenticated_append_and_stale_policy(self):
        a=self.args()
        result,response=self.exchange(a,"APPEND",self.event())
        self.assertEqual(result[:2],(True,old.ISSUED))
        self.assertEqual(response,list(result))
        self.assertFalse(self.exchange(a)[0][0])

    def test_wrong_peer_uid(self):
        a=self.args()
        a["peer_uid"]+=1
        self.assertFalse(self.exchange(a)[0][0])

    def test_wrong_peer_gid(self):
        a=self.args()
        a["peer_gid"]+=1
        self.assertFalse(self.exchange(a)[0][0])

    def test_wrong_policy_pin(self):
        self.assertFalse(self.exchange(dict(self.args(),expected_policy_sha256="f"*64))[0][0])

    def test_signed_false_policy(self):
        self.assertFalse(self.exchange(self.args(authorization="ALLOW"))[0][0])

    def test_wrong_challenge(self):
        self.assertFalse(self.exchange(self.args(),changes={"challenge":"f"*64})[0][0])

    def test_unknown_signer(self):
        self.assertFalse(self.exchange(self.args(),signers=helpers.pair("untrusted322"))[0][0])

    def test_extra_sql_refused(self):
        self.assertFalse(self.exchange(self.args(),changes={"sql":"SELECT 1"})[0][0])

    def test_gateway_role_reuse(self):
        self.gateway=self.client
        self.assertFalse(self.exchange(self.args())[0][0])

    def test_client_cannot_be_writer(self):
        self.client=self.f.f.writer
        self.assertFalse(self.exchange(self.args())[0][0])

    def test_invalid_permit_refused(self):
        e=self.event()
        e["permit"]="7b7d"
        self.assertFalse(self.exchange(self.args(),"APPEND",e)[0][0])

    def test_frame_capacity_and_timeout(self):
        a,b=socket.socketpair()
        try:
            b.sendall((candidate.MAX_FRAME+1).to_bytes(4,"big"))
            with self.assertRaises(ValueError):
                candidate._read(a,time.monotonic()+1)
            with self.assertRaises(TimeoutError):
                candidate._read(a,time.monotonic()-1)
        finally:
            a.close()
            b.close()

    def test_non_unix_transport_refused(self):
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as conn:
            with self.assertRaises(ValueError):
                candidate._peer(conn)
