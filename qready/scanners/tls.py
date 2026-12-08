"""Network TLS scanner with post-quantum key exchange detection.

Two techniques are combined:

1. A normal TLS connection (Python ssl) to read the negotiated protocol and
   cipher and the server certificate, plus one connection per protocol version
   to see which old versions are still accepted.

2. A hand-built TLS 1.3 ClientHello per key-exchange group. Each probe offers
   exactly one group and sends no key share. A server that supports the group
   must answer with a HelloRetryRequest naming it (RFC 8446, section 4.1.4);
   a server that does not support it answers with an alert. No keys are
   exchanged, so the probe is light and needs no post-quantum library.

The scanner only performs handshakes. It sends no application data and makes
no attempt to exploit anything. Only scan systems you are authorised to test.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import ssl
import struct
import warnings
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from cryptography import x509

from ..models import SOURCE_NETWORK, Endpoint, Finding
from .certs import cert_findings

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

# IANA TLS Supported Groups registry values
PQ_GROUPS = {
    "X25519MLKEM768": (0x11EC, "x25519mlkem768"),
    "SecP256r1MLKEM768": (0x11EB, "secp256r1mlkem768"),
    "SecP384r1MLKEM1024": (0x11ED, "secp384r1mlkem1024"),
    "MLKEM768": (0x0201, "ml-kem"),
    "MLKEM1024": (0x0202, "ml-kem"),
    "X25519Kyber768Draft00": (0x6399, "x25519kyber768draft"),
}
CLASSICAL_GROUPS = {
    "x25519": 0x001D,
    "secp256r1": 0x0017,
    "secp384r1": 0x0018,
    "ffdhe2048": 0x0100,
}
TLS13_SUITES = [0x1301, 0x1302, 0x1303]
SIG_ALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
            0x0807, 0x0808, 0x0904, 0x0905, 0x0906]

DEFAULT_TIMEOUT = 6.0


# ---------------------------------------------------------------------------
# Target parsing
# ---------------------------------------------------------------------------
def parse_target(t: str, default_port: int = 443) -> tuple[str, int]:
    t = t.strip()
    if "://" in t:
        u = urlparse(t)
        return u.hostname or "", u.port or default_port
    if t.startswith("["):  # [ipv6]:port
        host, _, rest = t[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if t.count(":") == 1:
        host, port = t.split(":")
        return host, int(port)
    return t, default_port


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Raw ClientHello probe
# ---------------------------------------------------------------------------
def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def build_client_hello(host: str, groups: list[int]) -> bytes:
    exts = b""
    if host and not _is_ip(host):
        name = host.encode("idna")
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        exts += _ext(0x0000, struct.pack("!H", len(entry)) + entry)
    glist = b"".join(struct.pack("!H", g) for g in groups)
    exts += _ext(0x000A, struct.pack("!H", len(glist)) + glist)
    sl = b"".join(struct.pack("!H", s) for s in SIG_ALGS)
    exts += _ext(0x000D, struct.pack("!H", len(sl)) + sl)
    exts += _ext(0x002B, b"\x02\x03\x04")          # supported_versions: TLS 1.3 only
    exts += _ext(0x002D, b"\x01\x01")              # psk_key_exchange_modes: psk_dhe_ke
    exts += _ext(0x0033, b"\x00\x00")              # key_share: empty, forces HelloRetryRequest
    suites = b"".join(struct.pack("!H", s) for s in TLS13_SUITES)
    body = (b"\x03\x03" + os.urandom(32)
            + b"\x20" + os.urandom(32)
            + struct.pack("!H", len(suites)) + suites
            + b"\x01\x00"
            + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def parse_server_response(data_iter) -> dict:
    """Parse the first handshake message. data_iter(n) must return n bytes."""
    hdr = data_iter(5)
    if len(hdr) < 5:
        return {"result": "no-response"}
    ctype, _ver, length = hdr[0], hdr[1:3], struct.unpack("!H", hdr[3:5])[0]
    payload = data_iter(length)
    if ctype == 0x15:
        desc = payload[1] if len(payload) > 1 else None
        return {"result": "alert", "alert": desc}
    if ctype != 0x16 or not payload or payload[0] != 0x02:
        return {"result": "unexpected", "content_type": ctype}
    body = payload[4:]
    p = 2  # legacy_version
    random = body[p:p + 32]; p += 32
    sid_len = body[p]; p += 1 + sid_len
    cipher = struct.unpack("!H", body[p:p + 2])[0]; p += 2
    p += 1  # compression
    selected_version = None
    selected_group = None
    if p + 2 <= len(body):
        ext_len = struct.unpack("!H", body[p:p + 2])[0]; p += 2
        end = p + ext_len
        while p + 4 <= end:
            et, el = struct.unpack("!HH", body[p:p + 4]); p += 4
            ed = body[p:p + el]; p += el
            if et == 0x002B and len(ed) >= 2:
                selected_version = struct.unpack("!H", ed[:2])[0]
            elif et == 0x0033 and len(ed) >= 2:
                selected_group = struct.unpack("!H", ed[:2])[0]
    return {
        "result": "hrr" if random == HRR_RANDOM else "server_hello",
        "cipher": cipher,
        "version": selected_version,
        "group": selected_group,
    }


def probe_group(host: str, port: int, group: int, timeout: float = DEFAULT_TIMEOUT) -> bool | None:
    """True if the server accepts the group for TLS 1.3, False if it refuses, None on error."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(build_client_hello(host, [group]))
            r = parse_server_response(lambda n: _recv_exact(s, n))
    except (OSError, struct.error, IndexError):
        return None
    if r["result"] in ("hrr", "server_hello") and r.get("version") == 0x0304:
        return r.get("group") == group
    if r["result"] in ("alert", "server_hello", "unexpected"):
        return False
    return None


# ---------------------------------------------------------------------------
# Standard handshakes
# ---------------------------------------------------------------------------
_VERSIONS = {
    "TLS 1.0": ssl.TLSVersion.TLSv1,
    "TLS 1.1": ssl.TLSVersion.TLSv1_1,
    "TLS 1.2": ssl.TLSVersion.TLSv1_2,
    "TLS 1.3": ssl.TLSVersion.TLSv1_3,
}


def _ctx(version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we assess the server; we do not trust it
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    if version is not None:
        with warnings.catch_warnings():  # testing old versions is the point
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = version
            ctx.maximum_version = version
    return ctx


def _handshake(host: str, port: int, version=None, timeout=DEFAULT_TIMEOUT):
    ctx = _ctx(version)
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=None if _is_ip(host) else host) as s:
            return s.version(), s.cipher(), s.getpeercert(binary_form=True)


def protocol_support(host: str, port: int, timeout=DEFAULT_TIMEOUT) -> dict[str, bool | None]:
    out: dict[str, bool | None] = {}
    for label, v in _VERSIONS.items():
        try:
            _handshake(host, port, v, timeout)
            out[label] = True
        except (ssl.SSLError, ConnectionResetError):
            out[label] = False
        except ValueError:  # local OpenSSL cannot offer this version
            out[label] = None
        except OSError:
            out[label] = None
    return out


# ---------------------------------------------------------------------------
# Endpoint scan
# ---------------------------------------------------------------------------
def scan_endpoint(target: str, timeout: float = DEFAULT_TIMEOUT) -> tuple[Endpoint, list[Finding]]:
    host, port = parse_target(target)
    label = f"{host}:{port}"
    ep = Endpoint(target=label, reachable=False)
    findings: list[Finding] = []
    try:
        version, cipher, der = _handshake(host, port, None, timeout)
    except Exception as exc:  # noqa: BLE001
        ep.error = f"{type(exc).__name__}: {exc}"[:200]
        return ep, findings

    ep.reachable = True
    ep.negotiated_protocol = version or ""
    ep.negotiated_cipher = cipher[0] if cipher else ""
    ep.protocols = protocol_support(host, port, timeout)

    # Post-quantum and classical group probes (TLS 1.3 only)
    for name, (code, _alg) in PQ_GROUPS.items():
        ep.pq_groups[name] = probe_group(host, port, code, timeout)
    classical = {name: probe_group(host, port, code, timeout) for name, code in CLASSICAL_GROUPS.items()}

    # Certificate
    if der:
        try:
            cert = x509.load_der_x509_certificate(der)
            cf = cert_findings(cert, label, SOURCE_NETWORK, extra={"endpoint": label})
            findings.extend(cf)
            ep.cert_subject = cf[0].detail.get("subject", "")
            ep.cert_key = cf[0].detail.get("key_label", "")
            ep.cert_sig_alg = next((f.detail.get("signature_algorithm", "") for f in cf
                                    if f.detail.get("role") == "certificate signature"), "")
            ep.cert_not_after = cf[0].detail.get("not_after", "")
        except Exception as exc:  # noqa: BLE001
            ep.error = f"certificate parse error: {exc}"[:200]

    # Protocol findings
    proto_ids = {"TLS 1.0": "tls1.0", "TLS 1.1": "tls1.1"}
    for p, alg in proto_ids.items():
        if ep.protocols.get(p):
            findings.append(Finding(SOURCE_NETWORK, alg, label, evidence=f"Server accepts {p}",
                                    detail={"endpoint": label, "role": "protocol"}))
    tls13 = ep.protocols.get("TLS 1.3")
    if tls13 is False and ep.protocols.get("TLS 1.2"):
        findings.append(Finding(SOURCE_NETWORK, "tls1.2", label,
                                evidence="TLS 1.3 not supported; TLS 1.2 has no standard post-quantum key exchange",
                                detail={"endpoint": label, "role": "protocol"}))
    elif tls13:
        findings.append(Finding(SOURCE_NETWORK, "tls1.3", label, evidence="Server supports TLS 1.3",
                                detail={"endpoint": label, "role": "protocol"}))

    # Key exchange findings
    supported_pq = [n for n, ok in ep.pq_groups.items() if ok]
    if supported_pq:
        for n in supported_pq:
            findings.append(Finding(SOURCE_NETWORK, PQ_GROUPS[n][1], label,
                                    evidence=f"Accepts post-quantum key exchange group {n}",
                                    detail={"endpoint": label, "role": "key exchange", "group": n}))
    else:
        offered = [n for n, ok in classical.items() if ok] or ["ECDHE/DHE (TLS 1.2)"]
        findings.append(Finding(SOURCE_NETWORK, "tls-classical-kex", label,
                                evidence="No post-quantum key exchange; classical only: " + ", ".join(offered),
                                detail={"endpoint": label, "role": "key exchange", "classical_groups": offered}))

    # Negotiated cipher
    c = ep.negotiated_cipher.upper()
    cipher_alg = None
    if "RC4" in c:
        cipher_alg = "rc4"
    elif "3DES" in c or "DES-CBC3" in c:
        cipher_alg = "3des"
    elif "AES_128" in c or "AES128" in c:
        cipher_alg = "aes-128"
    elif "AES_256" in c or "AES256" in c:
        cipher_alg = "aes-256"
    elif "CHACHA20" in c:
        cipher_alg = "chacha20"
    if (ep.negotiated_protocol in ("TLSv1", "TLSv1.1", "TLSv1.2") and c
            and not c.startswith(("ECDHE", "DHE", "EDH", "TLS_"))):
        findings.append(Finding(SOURCE_NETWORK, "rsa-enc", label,
                                evidence=f"RSA key transport cipher {ep.negotiated_cipher} (no forward secrecy)",
                                detail={"endpoint": label, "role": "key exchange"}))
    if cipher_alg:
        findings.append(Finding(SOURCE_NETWORK, cipher_alg, label, confidence="medium",
                                evidence=f"Negotiated cipher {ep.negotiated_cipher}",
                                detail={"endpoint": label, "role": "bulk cipher"}))
    return ep, findings


def scan_targets(targets: list[str], timeout: float = DEFAULT_TIMEOUT, workers: int = 8):
    endpoints: list[Endpoint] = []
    findings: list[Finding] = []
    targets = [t for t in (x.strip() for x in targets) if t and not t.startswith("#")]
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets) or 1))) as pool:
        for ep, fs in pool.map(lambda t: scan_endpoint(t, timeout), targets):
            endpoints.append(ep)
            findings.extend(fs)
    return endpoints, findings
