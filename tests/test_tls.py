import ssl
import struct

import pytest

from qready.scanners.tls import (HRR_RANDOM, build_client_hello, parse_server_response, parse_target,
                                 scan_endpoint)
from tests.tls_servers import make_cert, openssl_server, python_server


def test_parse_target():
    assert parse_target("example.com") == ("example.com", 443)
    assert parse_target("example.com:8443") == ("example.com", 8443)
    assert parse_target("https://example.com/login") == ("example.com", 443)
    assert parse_target("[::1]:9443") == ("::1", 9443)


def test_client_hello_shape():
    ch = build_client_hello("example.com", [0x11EC])
    assert ch[0] == 0x16 and ch[5] == 0x01
    assert struct.unpack("!H", ch[3:5])[0] == len(ch) - 5
    assert b"example.com" in ch
    assert b"\x00\x33\x00\x02\x00\x00" in ch  # empty key_share


def test_parse_hrr():
    body = (b"\x03\x03" + HRR_RANDOM + b"\x00" + b"\x13\x01" + b"\x00"
            + struct.pack("!H", 12) + b"\x00\x2b\x00\x02\x03\x04" + b"\x00\x33\x00\x02\x11\xec")
    hs = b"\x02" + struct.pack("!I", len(body))[1:] + body
    rec = b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs
    buf = [rec]

    def take(n):
        out, buf[0] = buf[0][:n], buf[0][n:]
        return out
    r = parse_server_response(take)
    assert r["result"] == "hrr" and r["group"] == 0x11EC and r["version"] == 0x0304


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    d = str(tmp_path_factory.mktemp("tls"))
    return {"ec": make_cert(d, "ec"), "legacy": make_cert(d, "rsa1024")}


@pytest.mark.skipif(ssl.OPENSSL_VERSION_INFO < (3, 5),
                    reason="a post-quantum test server needs OpenSSL 3.5+ in this Python")
def test_pq_server_detected(certs):
    with python_server(*certs["ec"]) as t:
        ep, fs = scan_endpoint(t, timeout=4)
    assert ep.reachable and ep.pq_groups["X25519MLKEM768"] is True
    assert "x25519mlkem768" in {f.algorithm_id for f in fs}
    assert "tls-classical-kex" not in {f.algorithm_id for f in fs}


def test_classical_server_flagged(certs):
    with python_server(*certs["ec"], groups="prime256v1") as t:
        ep, fs = scan_endpoint(t, timeout=4)
    assert ep.reachable and not ep.pq_ready
    assert "tls-classical-kex" in {f.algorithm_id for f in fs}


def test_legacy_server(certs):
    with openssl_server(*certs["legacy"], ["-cipher", "ALL:@SECLEVEL=0", "-no_tls1_3"]) as t:
        ep, fs = scan_endpoint(t, timeout=4)
    ids = {f.algorithm_id for f in fs}
    assert ep.protocols["TLS 1.0"] is True and ep.protocols["TLS 1.3"] is False
    assert {"tls1.0", "tls1.1", "tls1.2", "sha1", "tls-classical-kex"} <= ids


def test_unreachable():
    ep, fs = scan_endpoint("127.0.0.1:1", timeout=1)
    assert not ep.reachable and not fs and ep.error


def test_rsa_key_transport_flagged(certs):
    with openssl_server(*certs["legacy"], ["-cipher", "AES256-SHA:@SECLEVEL=0", "-no_tls1_3"]) as t:
        ep, fs = scan_endpoint(t, timeout=4)
    assert "rsa-enc" in {f.algorithm_id for f in fs}, (ep.negotiated_cipher, [f.algorithm_id for f in fs])
