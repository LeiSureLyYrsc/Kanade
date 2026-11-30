"""In-process control plane only: no Foundation process, Qt binary, TLS or media.

Client bodies mirror kanadecontroller.cpp and kanadesession.cpp. The host is
the shipped companion HTTP adapter, not the foreground lab runner. The shared
binding is test input; activation here does not demonstrate a verified channel.
"""
from dataclasses import replace
import secrets

import httpx
import pytest

from kanade.companion import IdentityEnvelope, build_decision_proof
from kanade.security.identity import build_keypair, sign_message
from kanade.windows_host_session import (
    HostSessionControlApi, build_activation_proof, channel_binding_wire,
)
from tests.pair_helpers import new_user
from tests.test_session_activation import _sign_activation


@pytest.mark.parametrize('portal_binding', [False, True], ids=['console-enrollment', 'webui-binding'])
def test_cross_account_online_control_plane(client, db, portal_binding):
    password = 'contract-test-password'
    for login in ('viewer', 'owner'):
        new_user(db, login, password)

    def post(path, body, headers=None, status=200):
        response = client.post('/v1/' + path, json=body, headers=headers)
        assert response.status_code == status, (path, response.status_code)
        return response.json()

    def bearer(token):
        return {'Authorization': 'Bearer ' + token}

    account = bearer(post('auth/login', {'login': 'viewer', 'password': password})['access_token'])
    denied = client.get('/v1/sessions/current', headers=account)
    assert denied.status_code == 403 and denied.json()['detail']['code'] == 'device_required'
    pub, seed = build_keypair()

    def signed(challenge):
        return {'challenge_id': challenge['challenge_id'],
                'proof': sign_message(seed, challenge['canonical_message'].encode())}

    enrollment = post('installations/challenge', {'role': 'client', 'public_key': pub,
                                                 'key_version': 1}, account)
    device = post('installations', signed(enrollment), account, 201)['installation']
    challenge = post('auth/device-challenge', {'installation_id': device['id']})
    viewer = bearer(post('auth/device-token', signed(challenge))['access_token'])

    def dispatch(req):
        return client.request(req.method, str(req.url), content=req.content, headers=req.headers)

    with HostSessionControlApi('https://testserver', transport=httpx.MockTransport(dispatch)) as host:
        pub, host_seed = build_keypair()
        if portal_binding:
            # Only the browser presents the account password. Core exchanges its own
            # key proof and code, then resumes the same device protocol as the CLI.
            root = 'https://testserver'
            assert client.post(root + '/v1/account/web/login', json={'login': 'owner', 'password': password},
                               headers={'Origin': root}).status_code == 204
            csrf = client.get(root + '/v1/account/web/session').json()['csrf_token']
            issued = client.post(root + '/v1/account/web/host-bindings', json={'public_key': pub, 'label': 'Desktop'},
                                 headers={'Origin': root, 'X-CSRF-Token': csrf})
            assert issued.status_code in (200, 201)
            code = issued.json()['code']
            assert client.post(root + '/v1/account/web/logout', headers={'Origin': root, 'X-CSRF-Token': csrf}).status_code == 204
            proof = sign_message(host_seed, f'kanade.host.bind.v1\n{code}\n{pub}'.encode('utf8'))
            redeemed = client.post(root + '/v1/host-bindings/redeem', json={'public_key': pub, 'code': code, 'proof': proof})
            assert redeemed.status_code in (200, 201)
            binding_info = redeemed.json()
            assert set(binding_info) == {'installation_id', 'user_id'}
            identity = IdentityEnvelope(binding_info['installation_id'], pub, host_seed, root, 0)
        else:
            host.login('owner', password)
            identity = host.enroll_host(public_key=pub, private_key=host_seed, label='Desktop')
        host.device_login(installation_id=identity.installation_id, private_key=host_seed)
        registered = host.register_host('Desktop')
        identity = replace(identity, host_id=registered['id'])
        host.heartbeat()
        request = post('pair-requests', {'device_code': registered['device_code_formatted'],
                                         'method': 'confirm'}, viewer, 201)
        pending, = host.list_pair_requests(registered['id'])
        assert pending.approvable and pending.id == request['id']
        assert not client.get('/v1/devices', headers=viewer).json()['devices']
        _, proof = build_decision_proof(identity, pending, 'approve')
        decision = host.decide(pending.id, decision='approve', nonce=pending.nonce, proof=proof)
        listed, = client.get('/v1/devices', headers=viewer).json()['devices']
        assert listed['grant_id'] == decision['grant_id']
        offer = post('sessions', {'grant_id': listed['grant_id']}, viewer, 201)
        sid = offer['session']['id']
        assert host.read_current_session().session_id == sid
        accepted = host.accept(sid)
        path = f'sessions/{sid}'
        ticket = post(path + '/tickets', None, viewer)['ticket']
        binding = secrets.token_bytes(32)
        _, proof = build_activation_proof(identity, view=accepted.view, ticket=accepted.ticket,
                                          channel_binding=binding)
        first = host.activate(sid, ticket=accepted.ticket, channel_binding=binding, proof=proof)
        assert first.activation.host_activated and not first.activation.both_activated
        from types import SimpleNamespace
        activation = _sign_activation(SimpleNamespace(private_key=seed), offer, role='client',
                                      ticket=ticket, binding_b64=channel_binding_wire(binding))
        assert post(path + '/activate', activation, viewer)['activation']['both_activated']
        assert host.read_current_state().activation.both_activated
        renewed = host.renew(sid)
        assert renewed.lease_until > renewed.server_time
        host.close_session(sid)
        assert client.get('/v1/sessions/current', headers=viewer).json()['session'] is None
