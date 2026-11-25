"""In-memory socket doubles for synthetic port-group verification.

No real socket is created here: ``FakeSocketFactory`` records every
``setsockopt``/``bind``/``close`` in order and can script bind failures per
port, so the whole-group rollback path is exercised without touching the
network or any real local port.
"""

from __future__ import annotations

import errno
from typing import Callable, Dict, List, Optional, Tuple

SO_EXCLUSIVEADDRUSE_EXPECTED = 5  # Windows value; tests assert by name elsewhere


class FakeSocket:
    def __init__(self, family: int, socktype: int, owner: "FakeSocketFactory") -> None:
        self.family = family
        self.socktype = socktype
        self.owner = owner
        self.events: List[Tuple[str, object]] = []
        self.closed = False
        self.bound_to: Optional[Tuple[str, int]] = None

    def setsockopt(self, level: int, optname: int, value: int) -> None:
        self.events.append(("setsockopt", (level, optname, value)))

    def bind(self, address: Tuple[str, int]) -> None:
        self.events.append(("bind", address))
        if address[1] in self.owner.fail_ports:
            raise OSError(errno.EADDRINUSE, "synthetic address in use")
        self.bound_to = address

    def close(self) -> None:
        self.events.append(("close", None))
        self.closed = True


class FakeSocketFactory:
    """Callable matching ``socket.socket``; returns recording doubles."""

    def __init__(self, fail_ports: Optional[set[int]] = None) -> None:
        self.fail_ports = set(fail_ports or ())
        self.created: List[FakeSocket] = []

    def __call__(self, family: int, socktype: int) -> FakeSocket:
        sock = FakeSocket(family, socktype, self)
        self.created.append(sock)
        return sock

    # convenience assertions -------------------------------------------
    def bound_ports(self) -> List[int]:
        return [s.bound_to[1] for s in self.created if s.bound_to is not None]

    def all_closed(self) -> bool:
        return all(s.closed for s in self.created)

    def exclusive_before_bind(self, exclusive_option: int) -> bool:
        """Every created socket set the exclusive option before any bind."""
        for sock in self.created:
            names = [e[0] for e in sock.events]
            if "bind" not in names:
                continue
            first_bind = names.index("bind")
            prior = sock.events[:first_bind]
            if not any(
                e[0] == "setsockopt" and e[1][1] == exclusive_option for e in prior
            ):
                return False
        return True
