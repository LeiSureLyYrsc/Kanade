"""Loopback reservation holder and synthetic service; no forwarding here."""
import signal
import threading
from .netlab import bind_all
from .standin_upstream import reply


def serve(mode):
    sockets = bind_all()
    if mode == 'host':
        for sock in sockets:
            threading.Thread(target=reply, args=(sock,), daemon=True).start()
    print('READY', flush=True)
    signal.pause()
