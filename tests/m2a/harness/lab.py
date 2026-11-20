import socket
import subprocess
import sys
from pathlib import Path
from .netlab import LO, UDP, bind_all

def conflict():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as owner:
        owner.bind(('0.0.0.0', UDP[-1]))
        owner.settimeout(2)
        p = subprocess.run([sys.executable, str(Path(__file__).resolve().parents[1] / 'kernel_probe.py'), 'reserve'], capture_output=True, timeout=3)
        assert p.returncode != 0 and b'48000' in p.stderr and b'conflict' in p.stderr
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.sendto(b'original owner', (LO, UDP[-1]))
        assert owner.recv(32) == b'original owner'
    for s in bind_all(): s.close()
    print('PASS late wildcard conflict: explicit error and exit, original owner works, all six ports reusable')
