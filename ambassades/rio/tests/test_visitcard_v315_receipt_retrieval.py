"""Synthetic signed remote receipts, strict framing and local history checks."""
import base64
import json
import unittest
from unittest.mock import patch
import test_visitcard_v314_evidence_publication as prior
import test_visitcard_v310_authority_succession as helpers
import test_visitcard_v308_recovery_succession as public
import visitcard_v315_receipt_retrieval as candidate
from visitcard_v173_state_transition import roster
from visitcard_witness_enrollment import _canonical


class Response:
    status=200
    def __init__(self,body=b"{}",headers=None):
        self.body=body
        self.headers=headers if headers is not None else [
            ("Content-Type","application/json"),("Content-Length",str(len(body)))]
    def getheaders(self):
        return self.headers
    def read(self,n):
        return self.body[:n]


class ReceiptRetrievalTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.EvidencePublicationTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.a,self.head=self.f.store()
        self.publication=self.f.audit(self.a,self.head)
        self.publication.pop("db")
        self.private=helpers.pair("external-retrieval315")
        self.names=sorted(self.private)
        self.routes={self.names[0]:dict(host="archive-a.example.org",ipv4="8.8.8.8",spki_sha256="a"*64),
                     self.names[1]:dict(host="archive-b.example.org",ipv4="1.1.1.1",spki_sha256="b"*64)}

    def params(self):
        return dict(db=self.db,publication=self.publication,routes=self.routes,
            expected_routes_sha256=candidate.route_pin(self.routes),
            archive_keys=public.public(self.private),archive_roster_pin=roster(public.public(self.private)))

    def response(self,route,receipt_pin,challenge,**changes):
        name=next(n for n,r in self.routes.items() if r==route)
        p=candidate.subject(name=name,challenge=challenge,
            federation_id=self.a["config"]["source"]["config"]["ledger"]["federation_id"],
            head=self.head,bundle_pin=json.loads(self.a["receipt_raw"])["payload"]["bundle_sha256"],
            receipt_pin=receipt_pin,routes_pin=candidate.route_pin(self.routes))
        p.update(changes)
        sig=self.private[name].sign(candidate.DOMAIN+name.encode()+b"\x00"+_canonical(p))
        return _canonical(dict(payload=p,signature=base64.urlsafe_b64encode(sig).rstrip(b"=").decode(),
                               receipt=json.loads(self.a["receipt_raw"])))

    def test_two_exact_signed_readbacks(self):
        with patch.object(candidate,"_fetch",side_effect=self.response) as fetch:
            self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))
            self.assertEqual(fetch.call_count,2)
            self.assertNotEqual(fetch.call_args_list[0].args[2],fetch.call_args_list[1].args[2])
        self.assertFalse(candidate.execution_permitted())

    def test_old_challenge_refused(self):
        with patch.object(candidate,"_fetch",side_effect=lambda r,p,c:self.response(r,p,"f"*64)):
            self.assertFalse(candidate.inspect(**self.params())[0])

    def test_wrong_signed_head_refused(self):
        with patch.object(candidate,"_fetch",side_effect=lambda r,p,c:self.response(
                r,p,c,publication_head_sha256="f"*64)):
            self.assertFalse(candidate.inspect(**self.params())[0])

    def test_second_archive_unavailable(self):
        def fetch(r,p,c):
            if r==self.routes[self.names[1]]:
                raise OSError("unavailable")
            return self.response(r,p,c)
        with patch.object(candidate,"_fetch",side_effect=fetch) as f:
            self.assertFalse(candidate.inspect(**self.params())[0])
            self.assertEqual(f.call_count,2)

    def test_wrong_route_pin_no_network(self):
        with patch.object(candidate,"_fetch") as fetch:
            self.assertFalse(candidate.inspect(**dict(self.params(),expected_routes_sha256="f"*64))[0])
            fetch.assert_not_called()

    def test_publisher_key_reuse_no_network(self):
        a=self.params()
        a.update(archive_keys=self.a["publisher_keys"],archive_roster_pin=self.a["publisher_roster_pin"])
        with patch.object(candidate,"_fetch") as fetch:
            self.assertFalse(candidate.inspect(**a)[0])
            fetch.assert_not_called()

    def test_local_addresses_refused(self):
        for ip in ("127.0.0.1","10.0.0.1","169.254.169.254","224.0.0.1","100.64.0.1"):
            routes={n:dict(r) for n,r in self.routes.items()}
            routes[self.names[0]]["ipv4"]=ip
            with self.assertRaises(ValueError):
                candidate.route_pin(routes)

    def test_duplicate_transport_identity_refused(self):
        for field in ("host","ipv4","spki_sha256"):
            routes={n:dict(r) for n,r in self.routes.items()}
            routes[self.names[0]][field]=routes[self.names[1]][field]
            with self.assertRaises(ValueError):
                candidate.route_pin(routes)

    def test_response_framing(self):
        self.assertEqual(candidate._read_response(Response()),b"{}")
        for headers in ([("Content-Type","text/html"),("Content-Length","2")],
                        [("Content-Type","application/json"),("Content-Length","99999")],
                        [("Content-Type","application/json"),("Content-Length","3")],
                        [("Content-Type","application/json"),("Content-Length","2"),("Content-Length","2")],
                        [("Content-Type","application/json"),("Content-Length","2"),("Transfer-Encoding","chunked")]):
            with self.assertRaises(ValueError):
                candidate._read_response(Response(headers=headers))

    def test_redirect_refused(self):
        r=Response()
        r.status=302
        with self.assertRaises(ValueError):
            candidate._read_response(r)

    def test_local_change_after_readback_refused(self):
        def fetch(r,p,c):
            raw=self.response(r,p,c)
            if r==self.routes[self.names[1]]:
                self.assertFalse(self.db.in_transaction)
                self.db.execute("DROP TRIGGER main.rio_v314_no_delete")
                self.db.execute("DELETE FROM main.rio_v314_evidence_publications")
                self.db.commit()
            return raw
        with patch.object(candidate,"_fetch",side_effect=fetch):
            self.assertFalse(candidate.inspect(**self.params())[0])

    def test_caller_transaction_untouched(self):
        a=self.params()
        self.db.execute("BEGIN")
        with patch.object(candidate,"_fetch") as fetch:
            self.assertFalse(candidate.inspect(**a)[0])
            fetch.assert_not_called()
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()

    def test_spki_mismatch_precedes_request(self):
        route=self.routes[self.names[0]]
        with patch.object(candidate.ssl,"create_default_context") as ctx, \
                patch.object(candidate.socket,"create_connection"), \
                patch.object(candidate.http.client,"HTTPSConnection") as conn, \
                patch.object(candidate,"_spki",return_value="f"*64):
            ctx.return_value.wrap_socket.return_value.getpeercert.return_value=b"cert"
            with self.assertRaises(ValueError):
                candidate._fetch(route,"a"*64,"b"*64)
            conn.return_value.request.assert_not_called()
