"""Run the shipped companion HTTP client against the real M1 ASGI routes."""
from dataclasses import replace

import httpx

from kanade.companion import KanadeApi, build_decision_proof
from kanade.security.identity import build_keypair
from tests.pair_helpers import device_auth, new_installation, new_user


def test_registered_companion_can_review_and_sign_for_another_users_install(client, db):
    new_user(db, "host-owner", password="owner-test-password")
    viewer = new_user(db, "viewer")
    laptop, _ = new_installation(db, viewer, "client", "Viewer laptop")
    viewer_headers = device_auth(db, viewer, laptop)

    def dispatch(req):
        response = client.request(req.method, str(req.url), content=req.content, headers=req.headers)
        return httpx.Response(response.status_code, content=response.content, headers=response.headers)

    with KanadeApi("https://testserver", transport=httpx.MockTransport(dispatch)) as companion:
        companion.login("host-owner", "owner-test-password")
        pub, seed = build_keypair()
        installation = companion.enroll_host(public_key=pub, private_key=seed, label="Test desktop")
        companion.device_login(installation_id=installation.installation_id, private_key=seed)
        host = companion.register_host("Test desktop")
        companion.heartbeat()
        submitted = client.post("/v1/pair-requests", headers=viewer_headers, json={
            "device_code": host["device_code_formatted"], "method": "confirm",
        })
        assert submitted.status_code == 201, submitted.text
        candidate, = companion.list_pair_requests(host["id"])
        assert candidate.approvable and candidate.id == submitted.json()["id"]
        _, signature = build_decision_proof(replace(installation, host_id=host["id"]), candidate, "approve")
        approved = companion.decide(candidate.id, decision="approve", nonce=candidate.nonce, proof=signature)
        assert approved["state"] == "approved"
        device, = client.get("/v1/devices", headers=viewer_headers).json()["devices"]
        assert device["grant_id"] == approved["grant_id"]
