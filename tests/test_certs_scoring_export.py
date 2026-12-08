import json
import os
import subprocess
import sys

import pytest

from qready import catalog as C
from qready.engine import redact, run, write_outputs
from qready.models import Finding
from qready.scanners.certs import scan_path
from qready.scoring import score_finding

HERE = os.path.dirname(__file__)
ROOT = os.path.join(HERE, "..")


@pytest.fixture(scope="session")
def certdir(tmp_path_factory):
    d = tmp_path_factory.mktemp("certs")
    subprocess.run([sys.executable, os.path.join(ROOT, "samples", "make_sample_certs.py"), str(d)],
                   check=True, capture_output=True)
    return str(d)


def test_cert_scanner(certdir):
    fs, info = scan_path(certdir)
    by = {(f.location, f.algorithm_id) for f in fs}
    assert ("legacy-core.crt", "sha1") in by
    assert ("legacy-core.crt", "rsa-sig") in by
    assert ("root-ca.crt", "rsa-sig") in by
    assert ("portal.der", "ecdsa") in by
    assert ("api-client.p12", "rsa") in by           # private key inside unprotected bundle
    assert ("authorized_keys", "ed25519") in by
    assert ("pq-pilot.crt", "ml-dsa") in by
    enc = [f for f in fs if f.location == "payments.key"]
    assert enc and enc[0].algorithm_id == "unknown"   # encrypted: never opened
    legacy_key = [f for f in fs if f.location == "legacy-core.key"][0]
    assert legacy_key.key_size == 1024 and legacy_key.detail["encrypted"] is False


def test_no_key_material_in_output(certdir):
    fs, _ = scan_path(certdir)
    blob = json.dumps([f.to_dict() for f in fs], default=str)
    assert "PRIVATE KEY-----" not in blob
    assert "MII" not in blob  # start of base64 DER


def _f(alg, **kw):
    return Finding(source=kw.pop("source", "code"), algorithm_id=alg, location="x", **kw)


def test_scoring_order():
    s = dict(shelf_life=10, migration_years=3, threat_year=2030)
    md5, kex, sig, aes128, aes256 = _f("md5"), _f("ecdh"), _f("ecdsa"), _f("aes-128"), _f("aes-256")
    for f in (md5, kex, sig, aes128, aes256):
        score_finding(f, **s)
    assert kex.risk_score > sig.risk_score > aes128.risk_score > aes256.risk_score == 0
    assert md5.priority in ("High", "Critical")
    assert aes256.priority == "Info"


def test_mosca_toggle():
    short = _f("ecdh"); long = _f("ecdh")
    score_finding(short, shelf_life=1, migration_years=1, threat_year=2040)
    score_finding(long, shelf_life=10, migration_years=3, threat_year=2030)
    assert long.risk_score == short.risk_score + 15


def test_small_rsa_bonus_and_low_confidence():
    a = _f("rsa", key_size=1024); b = _f("rsa", key_size=3072); c = _f("rsa", key_size=3072, confidence="low")
    for f in (a, b, c):
        score_finding(f, shelf_life=10, migration_years=3, threat_year=2030)
    assert a.risk_score == min(100, b.risk_score + 15)
    assert c.risk_score < b.risk_score


def test_redaction():
    assert "[redacted]" in redact('key = "' + "A" * 40 + '"')
    assert redact("hashlib.md5(data)") == "hashlib.md5(data)"


def test_every_finding_alg_in_catalog():
    fs = run(code_paths=[os.path.join(ROOT, "samples", "demo-bank")], progress=lambda m: None).findings
    unknown = {f.algorithm_id for f in fs if f.algorithm_id not in C.CATALOG and f.algorithm_id != "unknown"}
    assert not unknown


def test_end_to_end_outputs(tmp_path, certdir):
    r = run(client="T", code_paths=[os.path.join(ROOT, "samples", "demo-bank")], cert_paths=[certdir],
            progress=lambda m: None)
    paths = write_outputs(r, str(tmp_path))
    for p in paths.values():
        assert os.path.getsize(p) > 0
    cbom = json.load(open(paths["cbom"]))
    assert cbom["bomFormat"] == "CycloneDX" and cbom["specVersion"] == "1.6"
    assert all(c["type"] == "cryptographic-asset" for c in cbom["components"])
    assert any(c["cryptoProperties"]["assetType"] == "certificate" for c in cbom["components"])
    html = open(paths["report"], encoding="utf-8").read()
    assert "Quantum readiness score" in html
    assert 0 <= r.stats["readiness"] <= 100


def test_report_escapes_evidence(tmp_path):
    d = tmp_path / "src"
    d.mkdir()
    (d / "evil.js").write_text("crypto.createHash('md5') // <script>alert(1)</script>")
    r = run(code_paths=[str(d)], progress=lambda m: None)
    paths = write_outputs(r, str(tmp_path / "out"))
    html = open(paths["report"], encoding="utf-8").read()
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_pdf_export(tmp_path):
    pytest.importorskip("playwright")
    r = run(client="PDF test", code_paths=[os.path.join(ROOT, "samples", "demo-bank")], progress=lambda m: None)
    warnings = []
    paths = write_outputs(r, str(tmp_path), pdf=True, warn=warnings.append)
    if "pdf" not in paths:
        pytest.skip("no Chromium-based browser available: " + "; ".join(warnings))
    with open(paths["pdf"], "rb") as fh:
        assert fh.read(5) == b"%PDF-"


def test_pdf_failure_does_not_break_other_outputs(tmp_path, monkeypatch):
    import qready.pdf as qpdf

    def boom(*a, **k):
        raise qpdf.PdfUnavailable("no browser")
    monkeypatch.setattr(qpdf, "html_to_pdf", boom)
    r = run(code_paths=[os.path.join(ROOT, "samples", "demo-bank")], progress=lambda m: None)
    warnings = []
    paths = write_outputs(r, str(tmp_path), pdf=True, warn=warnings.append)
    assert "pdf" not in paths and os.path.exists(paths["report"])
    assert warnings and "no browser" in warnings[0]
