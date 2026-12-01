"""Run two native ABI consumers on an isolated Windows machine (no Sunshine)."""

import base64
import ctypes
import json
import queue
import socket
import subprocess
import sys
import threading
import time
from contextlib import ExitStack
from pathlib import Path


def b64(hexstr):
    return base64.b64encode(bytes.fromhex(hexstr)).decode("ascii")


# RFC 8032 vectors, public test credentials only.
HOST_SEED = b64("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
HOST_KEY = b64("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
CLIENT_SEED = b64("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
CLIENT_KEY = b64("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
SESSION = "12345678-0000-4000-8000-000000000000"


def reserve(stack, kind, port=0):
    s = stack.enter_context(socket.socket(socket.AF_INET, kind))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    s.bind(("127.0.0.1", port))
    return s.getsockname()[1]


class Peer:
    def __init__(self, executable, stack):
        self.proc = subprocess.Popen([executable], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, text=True, encoding="ascii")
        stack.callback(self.dispose)
        self.lines = queue.Queue()
        threading.Thread(target=self.read, daemon=True).start()
        assert self.response() == "open"

    def dispose(self):
        try:
            self.proc.stdin.close()
            assert self.proc.wait(timeout=8) == 0
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise
        finally:
            self.proc.stdout.close()

    def read(self):
        for line in self.proc.stdout:
            self.lines.put(line.rstrip())
        self.lines.put(None)

    def response(self):
        result = self.lines.get(timeout=8)
        assert result is not None, "native ABI consumer exited prematurely"
        return result

    def command(self, text):
        self.proc.stdin.write(text + "\n")
        self.proc.stdin.flush()
        return self.response()

    def message(self, kind, run, **values):
        assert self.command(json.dumps(dict(type=kind, version=1, session_id=SESSION,
                                            run_id=run, **values))) == "0"

    def poll(self):
        until = time.monotonic() + 22
        while time.monotonic() < until:
            response = self.command("poll")
            if response != "0":
                return json.loads(response)
            time.sleep(0.01)
        raise AssertionError("native ABI event timed out")


def group_released(stack):
    for kind, ports in [(socket.SOCK_STREAM, (47989, 47984, 48010)),
                        (socket.SOCK_DGRAM, (47998, 47999, 48000))]:
        for port in ports:
            reserve(stack, kind, port)


def main(executable):
    ticks = ctypes.windll.kernel32.GetTickCount64
    ticks.restype = ctypes.c_uint64
    with ExitStack() as children:
        with ExitStack() as sockets:
            group_released(sockets)
            hp = reserve(sockets, socket.SOCK_DGRAM)
            cp = reserve(sockets, socket.SOCK_DGRAM)
        host, client = Peer(executable, children), Peer(executable, children)
        for i in range(2):
            run = f"12345678-0000-4000-8000-{i + 1:012x}"
            host.message("start", run, role="host", local=f"127.0.0.1:{hp}",
                         peer=f"127.0.0.1:{cp}", local_seed=HOST_SEED, peer_key=CLIENT_KEY)
            assert host.poll()["type"] == "prepared"
            client.message("start", run, role="client", local=f"127.0.0.1:{cp}",
                           peer=f"127.0.0.1:{hp}", local_seed=CLIENT_SEED, peer_key=HOST_KEY)
            assert client.poll()["type"] == "prepared"
            a, b = host.poll(), client.poll()
            assert a == b and a["type"] == "channel" and a["run_id"] == run
            assert len(base64.b64decode(a["exporter"], validate=True)) == 32
            with ExitStack() as sockets:
                group_released(sockets)  # no group binds before authorization
            deadline = ticks() + (20000 if i == 0 else 3000)
            host.message("authorize", run, deadline_ms=deadline)
            client.message("authorize", run, deadline_ms=deadline)
            assert host.poll()["type"] == client.poll()["type"] == "ready"
            if i == 0:
                client.message("stop", run)
            assert client.poll() == host.poll() == -1
            assert client.command("close") == host.command("close") == "closed"
            with ExitStack() as sockets:
                group_released(sockets)
                reserve(sockets, socket.SOCK_DGRAM, hp)
                reserve(sockets, socket.SOCK_DGRAM, cp)
            if i == 0:
                assert client.command("reopen") == host.command("reopen") == "open"
    print("embedded C ABI smoke passed")


if __name__ == "__main__":
    if not sys.platform.startswith("win") or len(sys.argv) != 2 or not __debug__:
        sys.exit("usage (Windows, no -O): python run.py path/to/peer.exe")
    main(str(Path(sys.argv[1]).resolve(strict=True)))
