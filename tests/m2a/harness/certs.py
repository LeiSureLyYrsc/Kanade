import hashlib
import socket
import ssl
from .netlab import LO

def pinned(expected):
    ctx = ssl.create_default_context(cafile='/tmp/a-cert')
    ctx.load_verify_locations(cafile='/tmp/b-cert')
    with socket.create_connection((LO, 47984), timeout=3) as conn, ctx.wrap_socket(conn, server_hostname=LO) as tls:
        if hashlib.sha256(tls.getpeercert(binary_form=True)).digest() != expected:
            raise ValueError('pin mismatch')
        tls.sendall(b'applist')
        assert tls.recv(32) == b'list'
