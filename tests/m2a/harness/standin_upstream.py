import socket
import ssl
from pathlib import Path

def reply(s):
    if s.type == socket.SOCK_STREAM:
        s.listen()
        while True:
            conn, _ = s.accept()
            with conn:
                if s.getsockname()[1] == 47984:
                    ident = 'b' if Path('/tmp/k2a-swap-cert').exists() else 'a'
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    ctx.load_cert_chain(f'/tmp/{ident}-cert', f'/tmp/{ident}-key')
                    try:
                        with ctx.wrap_socket(conn, server_side=True) as tls:
                            if tls.recv(32) == b'applist':
                                tls.sendall(b'list')
                    except (ssl.SSLError, ConnectionError):
                        pass
                    continue
                if s.getsockname()[1] == 47989:
                    conn.sendall(b'ready')
                with conn.makefile('rb') as reader:
                    msg = reader.read()
                conn.sendall(b'host:' + msg)
    else:
        while True:
            msg, peer = s.recvfrom(16384)
            s.sendto(msg, peer)
