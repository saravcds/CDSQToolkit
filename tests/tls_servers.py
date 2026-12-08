"""Local TLS servers for testing the network scanner.

- pq_server:      Python ssl (OpenSSL 3.5+) with default groups, which include X25519MLKEM768
- classic_server: Python ssl limited to the secp256r1 group (no post-quantum)
- legacy_server:  `openssl s_server` (system OpenSSL) allowing TLS 1.0 and old ciphers, TLS 1.2 max
"""
from __future__ import annotations

import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
from contextlib import contextmanager


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _serve(ctx: ssl.SSLContext, sock: socket.socket, stop: threading.Event):
    sock.settimeout(0.3)
    while not stop.is_set():
        try:
            conn, _ = sock.accept()
        except OSError:
            continue
        def handle(c):
            try:
                c.settimeout(5)
                with ctx.wrap_socket(c, server_side=True) as t:
                    try:
                        t.recv(1)
                    except OSError:
                        pass
            except Exception:  # noqa: BLE001 - probes abort handshakes on purpose
                try:
                    c.close()
                except OSError:
                    pass
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


@contextmanager
def python_server(certfile: str, keyfile: str, groups: str | None = None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    if groups:
        ctx.set_ecdh_curve(groups)
    port = _free_port()
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(50)
    stop = threading.Event()
    th = threading.Thread(target=_serve, args=(ctx, sock, stop), daemon=True)
    th.start()
    try:
        yield f"127.0.0.1:{port}"
    finally:
        stop.set()
        sock.close()


@contextmanager
def openssl_server(certfile: str, keyfile: str, extra: list[str]):
    exe = shutil.which("openssl")
    if not exe:
        raise RuntimeError("openssl CLI not found")
    port = _free_port()
    cmd = [exe, "s_server", "-accept", str(port), "-cert", certfile, "-key", keyfile,
           "-quiet", "-naccept", "200"] + extra
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            time.sleep(0.1)
    try:
        yield f"127.0.0.1:{port}"
    finally:
        proc.kill()
        proc.wait()


def make_cert(tmp: str, key_type: str = "ec") -> tuple[str, str]:
    """Create a throwaway self-signed certificate using the openssl CLI."""
    cert = os.path.join(tmp, f"{key_type}.crt")
    key = os.path.join(tmp, f"{key_type}.key")
    if key_type == "rsa1024":
        newkey, md = ["-newkey", "rsa:1024"], "-sha1"
    elif key_type == "rsa":
        newkey, md = ["-newkey", "rsa:2048"], "-sha256"
    else:
        newkey, md = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"], "-sha256"
    subprocess.run(["openssl", "req", "-x509", *newkey, md, "-nodes", "-days", "30",
                    "-subj", f"/CN={key_type}.test", "-keyout", key, "-out", cert],
                   check=True, capture_output=True)
    return cert, key
