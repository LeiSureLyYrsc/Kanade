"""Synthetic public inputs only; no live host, state or executable required."""
import base64
import hashlib
import json
from pathlib import Path
import runpy

import pytest


main = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'scripts/lab/check_inputs.py'))['main']


@pytest.fixture
def pair(tmp_path):
    client = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    pin = 'b' * 64
    root = 'D:/client-lab'
    core_tree = 'D:/Github/RemoteAPP/build/rem2-foundation/sample'
    conf = (b'lan_encryption_mode = 2\nport = 47989\nbind_address = 127.0.0.1\n'
            b'address_family = ipv4\nupnp = disabled\nsystem_tray = disabled\norigin_web_ui_allowed = pc\n')
    h = dict(version=1, api_url='https://lab.invalid', ca_bundle=None, state_dir='D:/host/state',
             client_installation_id=client, client_key_version=1,
             client_key_fingerprint=hashlib.sha256(b'C'*32).hexdigest(),
             foundation_executable=core_tree+'/sunshine.exe', foundation_executable_sha256=pin,
             foundation_pin_sha256=pin, foundation_config=core_tree+'/config/sunshine.conf',
             foundation_config_sha256=hashlib.sha256(conf).hexdigest(),
             transport_executable='D:/host/sidecar.exe', transport_workdir='D:/host', transport_args=[],
             transport_auxiliary=[], transport_sha256=pin, local_endpoint='192.0.2.1:52001',
             peer_endpoint='192.0.2.2:52002', peer_installation_id=client,
             peer_key=base64.b64encode(b'C'*32).decode())
    r = dict(version=1, api_origin=h['api_url'], client=dict(installation_id=client,key_version=1),
             sidecar=dict(executable_path=root+'/sidecar.exe', executable_sha256=pin),
             peer=dict(host_id='bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
                       host_installation_id='cccccccc-cccc-4ccc-8ccc-cccccccccccc', host_key_version=1,
                       host_public_key=base64.b64encode(b'H'*32).decode(), host_app_version='7.1.431.-1',
                       quic=h['local_endpoint']), local=dict(quic=h['peer_endpoint']), handshake_timeout_ms=1000)

    def check():
        files = [tmp_path / s for s in ('host','runtime','core')]
        for path, data in zip(files, [json.dumps(h).encode(), json.dumps(r).encode(), conf]):
            path.write_bytes(data)
        return main([*files,pin,root])
    return h,r,check


def test_offline_pair(pair):
    assert pair[2]() == 0


@pytest.mark.parametrize('case', ['mirror','unknown','role','pin','origin','core','key','version'])
def test_refused(pair, case, capsys):
    h,r,check = pair
    if case == 'mirror': r['local']['quic'] = h['local_endpoint']
    if case == 'unknown': r['private-machine-value'] = 'private-machine-value'
    if case == 'role': h['peer_installation_id'] = r['peer']['host_installation_id']
    if case == 'pin': h['transport_sha256'] = 'c'*64
    if case == 'origin': h['api_url'] = r['api_origin'] = 'https://127.0.0.1'
    if case == 'core': h['foundation_config'] = 'D:/private-machine-value'
    if case == 'key': h['client_key_fingerprint'] = 'c'*64
    if case == 'version': r['client']['key_version'] = 2
    assert check() == 1
    assert 'private-machine-value' not in capsys.readouterr().out
