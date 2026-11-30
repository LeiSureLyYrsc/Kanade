"""Offline consistency check. Never open a path taken from a manifest."""
import base64
import hashlib
import ipaddress
import json
from pathlib import Path, PureWindowsPath
import re
import sys
from urllib.parse import urlsplit
from uuid import UUID

from kanade import windows_host_lab as lab


class Refusal(ValueError):
    pass


def require(condition, code):
    if not condition:
        raise Refusal(code)


def pairs(items):
    result = dict(items)
    require(len(result) == len(items), 'duplicate_field')
    return result


def bounded(path):
    with open(path, 'rb') as stream:
        data = stream.read(65537)
    require(len(data) <= 65536, 'input_size')
    return data


def keys(obj, fields):
    require(type(obj) is dict and set(obj) == set(fields.split()), 'runtime_fields')


def remote(address):
    ip = ipaddress.IPv4Address(address)
    return 0 < ip.packed[0] < 224 and not (ip.is_loopback or ip.is_link_local)


def origin(value):
    require(type(value) is str, 'origin')
    parts = urlsplit(value)
    host = parts.hostname or ''
    require(len(host) <= 253 and all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
            for label in host.split('.')), 'origin')
    if re.fullmatch(r'[0-9.]+', host):
        require(remote(host), 'origin')
    require(host != 'localhost' and not host.endswith('.localhost'), 'origin')
    require(parts.scheme in ('http', 'https'), 'origin')
    if parts.scheme == 'http':
        lab._http_consent(value)
    default_port = 80 if parts.scheme == 'http' else 443
    require(value == parts.scheme + '://' + host + (f':{parts.port}' if parts.port not in (default_port, None) else '')
            and parts.port != 0, 'origin')


def validate(host_path, runtime_path, core_path, tagged_pin, client_root):
    h = lab.load_manifest(host_path)
    # The host loader historically coerces versions with int(). Staged JSON
    # must actually carry an integer, never a boolean, string or fraction.
    raw_host = json.loads(bounded(host_path).decode(), object_pairs_hook=pairs)
    require(type(raw_host['client_key_version']) is int and
            raw_host['client_key_version'] == h.client_key_version, 'key_version')
    r = json.loads(bounded(runtime_path).decode(), object_pairs_hook=pairs)
    keys(r, 'version api_origin client sidecar peer local handshake_timeout_ms')
    c, s, p = r['client'], r['sidecar'], r['peer']
    keys(c, 'installation_id key_version')
    keys(s, 'executable_path executable_sha256')
    keys(p, 'host_id host_installation_id host_key_version host_public_key host_app_version quic')
    keys(r['local'], 'quic')
    require(type(r['version']) is int and r['version'] == 1, 'runtime_version')
    origin(r['api_origin'])
    require(r['api_origin'] == h.api_url, 'origin_mismatch')
    for value in (c['installation_id'], p['host_installation_id'], p['host_id']):
        u = UUID(str(value))
        require(str(u) == value and u.version == 4, 'uuid')
    require(c['installation_id'] == h.client_installation_id == h.peer_installation_id
            and p['host_installation_id'] != c['installation_id'], 'installation')
    for version in (c['key_version'], p['host_key_version']):
        require(type(version) is int and 1 <= version <= 2147483647, 'key_version')
    require(c['key_version'] == h.client_key_version, 'key_version')
    require(lab._peer_fingerprint(h).lower() == h.client_key_fingerprint, 'client_fingerprint')
    pub = base64.b64decode(p['host_public_key'], validate=True)
    require(len(pub) == 32 and base64.b64encode(pub).decode() == p['host_public_key']
            and p['host_public_key'] != h.peer_key, 'host_key')
    require(re.fullmatch('[0-9][0-9.-]{0,31}', p['host_app_version']), 'app_version')
    require(type(r['handshake_timeout_ms']) is int and 1000 <= r['handshake_timeout_ms'] <= 60000,
            'handshake_timeout')
    require((p['quic'], r['local']['quic']) == (h.local_endpoint, h.peer_endpoint), 'endpoint_mirror')
    addresses = set()
    for endpoint in (h.local_endpoint, h.peer_endpoint):
        address, port = endpoint.split(':')
        require(remote(address) and int(port) not in {47989,47984,48010,47998,47999,48000,47990,48001},
                'outer_endpoint')
        addresses.add(address)
    require(len(addresses) == 2, 'outer_endpoint')
    require(not h.transport_args and not h.transport_auxiliary, 'sidecar_overrides')
    require(re.fullmatch('[0-9a-f]{64}', tagged_pin) and
            tagged_pin == h.transport_sha256 == s['executable_sha256'], 'sidecar_pin')
    root, exe = PureWindowsPath(client_root), PureWindowsPath(s['executable_path'])
    require(root.is_absolute() and root.drive.lower() == 'd:' and root in exe.parents
            and '..' not in exe.parts and exe.suffix.lower() == '.exe', 'sidecar_path')
    core = bounded(core_path)
    require(hashlib.sha256(core).hexdigest() == h.foundation_config_sha256, 'core_pin')
    config = lab.parse_foundation_config('offline', core.decode())
    exe, conf = PureWindowsPath(h.foundation_executable), PureWindowsPath(h.foundation_config)
    require(exe.parent.parent == PureWindowsPath(lab._PORTABLE_ROOT) and exe.suffix.lower() == '.exe'
            and re.fullmatch('[A-Za-z0-9_-]+', exe.parent.name)
            and conf == exe.parent / 'config' / 'sunshine.conf'
            and h.foundation_pin_sha256 == h.foundation_executable_sha256, 'core_path')
    require(config.values == lab._REQUIRED_LAB_CONFIG, 'core_settings')


def main(args):
    if len(args) != 5:
        print('Usage: check_inputs.py HOST_JSON RUNTIME_JSON CORE_CONF TAGGED_SHA256 CLIENT_ROOT')
        return 2
    try:
        validate(*args)
    except Refusal as exc:
        print(f'REFUSED: {exc}')  # fixed codes only
        return 1
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError,
            lab.LabError, lab.FoundationRefused):
        print('REFUSED: input_invalid')
        return 1
    print('PASS: offline inputs consistent; physical and live gates not checked')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
