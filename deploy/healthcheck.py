"""Container health probe for the Kanade app image.

Checks, in order (any failure exits non-zero so the container is "unhealthy"):

1. the ASGI server accepts TCP connections on 127.0.0.1:$KANADE_PORT;
2. the database is reachable through the app's own engine
   (settings validation + ``SELECT 1`` with pool pre-ping);
3. the unauthenticated login page returns HTTP 200.

Runs unprivileged as the image's USER with the app container's environment.
"""

from __future__ import annotations

import os
import socket
import sys
import urllib.request

HOST = "127.0.0.1"
PORT = int(os.environ.get("KANADE_PORT", "8000"))


def tcp_ok() -> bool:
    try:
        socket.create_connection((HOST, PORT), timeout=3).close()
        return True
    except OSError:
        return False


def db_ok() -> bool:
    try:
        from sqlalchemy import text

        from kanade.persistence.db import engine

        with engine().connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def http_ok() -> bool:
    try:
        status = urllib.request.urlopen(f"http://{HOST}:{PORT}/login", timeout=5).status
    except Exception:
        return False
    return status == 200


def main() -> int:
    if not (tcp_ok() and db_ok() and http_ok()):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
