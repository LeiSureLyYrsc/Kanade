import errno
import hashlib
import socket
import ssl
from pathlib import Path
from .certs import pinned
from .netlab import LO, UDP
from .probe_relay import no_reply

def client():
    for port in (47989, 48010):
        with socket.create_connection((LO, port), timeout=3) as s:
            s.sendall(b'hello'); s.shutdown(socket.SHUT_WR)
            with s.makefile('rb') as r:
                assert r.read() == (b'ready' if port == 47989 else b'') + b'host:hello'
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path('/tmp/a-cert').read_text())).digest()
    pinned(pin)
    Path('/tmp/k2a-swap-cert').touch()
    try: pinned(pin)
    except ValueError as exc: assert str(exc) == 'pin mismatch'
    else: raise AssertionError('replaced peer accepted')
    print('PASS kernel loopback TCP x3: half close, TLS fixture exact pin and trusted replacement rejected', flush=True)
    for port in UDP:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3)
            for size in (0, 37, 1072, 1408):
                message = bytes([port % 256]) * size
                s.sendto(message, (LO, port))
                assert s.recvfrom(16384) == (message, (LO, port))
    print('PASS kernel loopback UDP x3: distinct packet sizes and return endpoints', flush=True)
    # Exact negotiated upper tier. Observe whether the kernel fragments,
    # rejects, or delivers; this must not silently count as A/V success.
    for size in (1436, 1440):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((LO, UDP[0])); s.settimeout(1)
            s.setsockopt(socket.IPPROTO_IP, 10, 2)  # Linux IP_MTU_DISCOVER=IP_PMTUDISC_DO
            try:
                s.send(bytes(size)); actual = s.recv(2048)
                assert actual == bytes(size)
                outcome = 'delivered'
            except OSError as exc:
                outcome = 'timeout' if isinstance(exc, TimeoutError) else f'errno={exc.errno}'
            print(f'MTU fixture UDP payload={size} DF; outcome={outcome}', flush=True)
            assert outcome == ('delivered' if size == 1436 else f'errno={errno.EMSGSIZE}')
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as a, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as b:
        for s, msg in ((a, b'flow-a'), (b, b'flow-b')):
            s.settimeout(2); s.sendto(msg, (LO, UDP[0]))
        assert b.recv(32) == b'flow-b' and a.recv(32) == b'flow-a'
    for proto, port in ((socket.SOCK_STREAM, 47990), (socket.SOCK_DGRAM, 48001)):
        with socket.socket(socket.AF_INET, proto) as s:
            s.settimeout(0.4)
            if proto == socket.SOCK_STREAM: assert s.connect_ex((LO, port)) != 0
            else: s.sendto(b'no mic', (LO, port)); no_reply(s)
    print('PASS UDP peer separation; no management TCP or microphone UDP mapping')
