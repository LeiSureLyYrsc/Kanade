"""Real local HTTPS uvicorn server on an ephemeral loopback port.

The certificate is a runtime-generated, self-signed, test-only ECDSA P-256 cert
for ``localhost``/``127.0.0.1``; it is written to a disposable directory under
``build/`` on D: and removed afterwards.  No external network access is needed
or made.
"""
from __future__ import annotations

import contextlib
import datetime
import shutil
import socket
import ssl
import threading
import time
from pathlib import Path
from typing import Iterator

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _make_self_signed_cert(directory: Path) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kanade-browser-test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=2))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost")]
                + [x509.IPAddress(ip) for ip in _loopback_ips()]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    key_path = directory / "test-only-key.pem"
    cert_path = directory / "test-only-cert.pem"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def _loopback_ips():
    import ipaddress

    return [ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")]


@contextlib.contextmanager
def serve_https(app, work_dir: Path) -> Iterator[str]:
    """Run ``app`` under uvicorn with TLS on 127.0.0.1:<ephemeral>; yield base URL."""
    import uvicorn

    cert_dir = Path(work_dir) / "cert"
    cert_path, key_path = _make_self_signed_cert(cert_dir)
    port = _free_loopback_port()
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        ssl_certfile=str(cert_path),
        ssl_keyfile=str(key_path),
        # The app talks only to itself and the local browser.
        limit_max_requests=100000,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True, name="kanade-test-uvicorn")
    thread.start()
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if server.started:
                break
            if thread.is_alive() is False:  # pragma: no cover - startup crash
                raise RuntimeError("uvicorn test server exited during startup")
            time.sleep(0.05)
        else:  # pragma: no cover - startup timeout
            raise RuntimeError("uvicorn test server did not start in time")
        yield f"https://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=15)
        shutil.rmtree(cert_dir, ignore_errors=True)
