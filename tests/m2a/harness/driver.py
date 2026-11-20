import socket
import time
from pathlib import Path
from .netlab import LO, UDP, bind_all
from .probe_relay import no_reply

def live():
    with socket.create_connection((LO, 47989), timeout=2) as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        assert tcp.recv(5) == b'ready'
        udp.connect((LO, UDP[0])); udp.settimeout(1); udp.send(b'before'); assert udp.recv(32) == b'before'
        print('ESTABLISHED', flush=True)
        while not Path('/tmp/k2a-path-closed').exists(): time.sleep(.05)
        try: tcp.sendall(b'after'); tcp.shutdown(socket.SHUT_WR)
        except OSError: pass
        no_reply(tcp)
        try: udp.send(b'after')
        except OSError: pass
        no_reply(udp)
        with socket.socket() as new:
            new.settimeout(1); assert new.connect_ex((LO, 47989)) != 0
    for s in bind_all(): s.close()
    print('PASS explicit teardown: established TCP/UDP cannot deliver, new TCP refused, all six bindings released')
