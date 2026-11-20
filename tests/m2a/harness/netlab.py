import socket

TCP = (47989, 47984, 48010)
UDP = (47998, 47999, 48000)
LO = '127.0.0.1'


def bind_all():
    sockets = []
    for kind, ports in ((socket.SOCK_STREAM, TCP), (socket.SOCK_DGRAM, UDP)):
        for port in ports:
            s = socket.socket(socket.AF_INET, kind)
            try:
                s.bind((LO, port))
            except OSError as exc:
                s.close()
                for prev in sockets:
                    prev.close()
                raise SystemExit(f'conflict {kind.name} {LO}:{port}: {exc.strerror}')
            sockets.append(s)
    return sockets
