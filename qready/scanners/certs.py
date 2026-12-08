"""Certificate and key file scanner.

Reads X.509 certificates, CSRs, public/private keys, SSH keys and PKCS#12 bundles.
Only metadata is recorded (algorithm, size, dates, names). Private key material
is never written to any output, and encrypted keys or keystores are not opened.
"""
from __future__ import annotations

import datetime as dt
import os
import re
from typing import Iterable

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519
from cryptography.hazmat.primitives.serialization import pkcs12

from ..models import SOURCE_CERT, SOURCE_KEY, Finding

CERT_EXT = {".pem", ".crt", ".cer", ".der", ".key", ".p12", ".pfx", ".pub", ".csr", ".req",
            ".p7b", ".p7c", ".jks", ".keystore", ".bks", ".ppk"}
KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk",
             "authorized_keys", "ssh_host_rsa_key", "ssh_host_ecdsa_key", "ssh_host_ed25519_key",
             "ssh_host_dsa_key"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
MAX_BYTES = 1_000_000

# OIDs that the cryptography library may not map to key classes.
PQ_SIG_OIDS = {
    "2.16.840.1.101.3.4.3.17": ("ml-dsa", "ML-DSA-44"),
    "2.16.840.1.101.3.4.3.18": ("ml-dsa", "ML-DSA-65"),
    "2.16.840.1.101.3.4.3.19": ("ml-dsa", "ML-DSA-87"),
    **{f"2.16.840.1.101.3.4.3.{n}": ("slh-dsa", "SLH-DSA") for n in range(20, 32)},
}
PQ_KEM_OIDS = {
    "2.16.840.1.101.3.4.4.1": ("ml-kem", "ML-KEM-512"),
    "2.16.840.1.101.3.4.4.2": ("ml-kem", "ML-KEM-768"),
    "2.16.840.1.101.3.4.4.3": ("ml-kem", "ML-KEM-1024"),
}


def describe_public_key(key) -> tuple[str, int | None, str]:
    """Return (algorithm_id, size_in_bits, label) for a public or private key object."""
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return "rsa", key.key_size, f"RSA-{key.key_size}"
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return "ec", key.curve.key_size, f"EC {key.curve.name}"
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return "ed25519", 256, "Ed25519"
    if isinstance(key, (ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
        return "ed448", 456, "Ed448"
    if isinstance(key, (x25519.X25519PublicKey, x25519.X25519PrivateKey)):
        return "x25519", 256, "X25519"
    if isinstance(key, (x448.X448PublicKey, x448.X448PrivateKey)):
        return "x448", 448, "X448"
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return "dsa", key.key_size, f"DSA-{key.key_size}"
    if isinstance(key, (dh.DHPublicKey, dh.DHPrivateKey)):
        return "dh", key.key_size, f"DH-{key.key_size}"
    name = type(key).__name__.lower()
    if "mlkem" in name:
        return "ml-kem", None, "ML-KEM"
    if "mldsa" in name:
        return "ml-dsa", None, "ML-DSA"
    return "unknown", None, type(key).__name__


def describe_signature(oid_dotted: str, name: str) -> list[str]:
    """Map a certificate signature algorithm to catalogue ids (may be two: hash + scheme)."""
    if oid_dotted in PQ_SIG_OIDS:
        return [PQ_SIG_OIDS[oid_dotted][0]]
    n = name.lower()
    out = []
    if "md5" in n:
        out.append("md5")
    elif "sha1" in n or n in ("sha1withrsaencryption", "ecdsa-with-sha1", "dsa-with-sha1"):
        out.append("sha1")
    if "rsa" in n:
        out.append("rsa-sig")
    elif "ecdsa" in n:
        out.append("ecdsa")
    elif "ed25519" in n:
        out.append("ed25519")
    elif "ed448" in n:
        out.append("ed448")
    elif "dsa" in n:
        out.append("dsa")
    return out or ["unknown"]


def _name(n: x509.Name) -> str:
    try:
        cn = n.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        if cn:
            return str(cn[0].value)
        return n.rfc4514_string()[:120]
    except Exception:  # noqa: BLE001
        return "?"


def _not_after(cert: x509.Certificate) -> dt.datetime:
    try:
        return cert.not_valid_after_utc
    except AttributeError:  # older cryptography
        return cert.not_valid_after.replace(tzinfo=dt.timezone.utc)


def cert_findings(cert: x509.Certificate, location: str, source: str = SOURCE_CERT,
                  extra: dict | None = None) -> list[Finding]:
    """Findings for one certificate: its public key and its signature."""
    subject = _name(cert.subject)
    issuer = _name(cert.issuer)
    not_after = _not_after(cert)
    now = dt.datetime.now(dt.timezone.utc)
    years_left = round((not_after - now).days / 365.25, 1)
    is_ca = False
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bool(bc.ca)
    except x509.ExtensionNotFound:
        pass
    base = {
        "subject": subject, "issuer": issuer, "not_after": not_after.date().isoformat(),
        "years_to_expiry": years_left, "is_ca": is_ca, "self_signed": cert.subject == cert.issuer,
        "serial": format(cert.serial_number, "x")[:40],
    }
    if extra:
        base.update(extra)

    out: list[Finding] = []
    # Public key
    key_oid = getattr(cert, "public_key_algorithm_oid", None)
    key_oid_s = key_oid.dotted_string if key_oid is not None else ""
    if key_oid_s in PQ_KEM_OIDS or key_oid_s in PQ_SIG_OIDS:
        alg_id, label = (PQ_KEM_OIDS.get(key_oid_s) or PQ_SIG_OIDS[key_oid_s])
        size = None
    else:
        try:
            alg_id, size, label = describe_public_key(cert.public_key())
        except Exception:  # noqa: BLE001 - unsupported key type
            alg_id, size, label = "unknown", None, f"OID {key_oid_s or '?'}"
    # A certificate key authenticates (signs). RSA key transport only exists in old TLS 1.2
    # RSA cipher suites, which the network scanner reports separately.
    if alg_id == "ec":
        alg_id = "ecdsa"
    elif alg_id == "rsa":
        alg_id = "rsa-sig"
    out.append(Finding(
        source=source, algorithm_id=alg_id, location=location, key_size=size,
        evidence=f"Certificate key {label} - {subject}",
        detail={**base, "role": "certificate public key", "key_label": label},
    ))
    # Signature algorithm
    sig_oid = cert.signature_algorithm_oid.dotted_string
    sig_name = getattr(cert.signature_algorithm_oid, "_name", "") or sig_oid
    for sid in describe_signature(sig_oid, sig_name):
        out.append(Finding(
            source=source, algorithm_id=sid, location=location,
            evidence=f"Signed with {sig_name} by {issuer}",
            detail={**base, "role": "certificate signature", "signature_algorithm": sig_name},
        ))
    return out


def iter_files(root: str) -> Iterable[str]:
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext in CERT_EXT or fn in KEY_NAMES:
                yield os.path.join(dirpath, fn)


PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.S)
SSH_PUB = re.compile(rb"^(?:[^\s]+\s+)?((?:ssh|ecdsa-sha2|sk-ssh|sk-ecdsa)-[\w@.-]+)\s+([A-Za-z0-9+/=]+)", re.M)


def scan_file(path: str, display: str) -> tuple[list[Finding], list[str]]:
    notes: list[str] = []
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return [], [f"{display}: skipped (larger than 1 MB)"]
        data = open(path, "rb").read()
    except OSError as exc:
        return [], [f"{display}: {exc}"]

    ext = os.path.splitext(path)[1].lower()
    findings: list[Finding] = []

    if ext in (".jks", ".keystore", ".bks"):
        findings.append(Finding(SOURCE_KEY, "unknown", display, confidence="low",
                                evidence="Java keystore found - open with keytool to inventory its entries",
                                detail={"role": "keystore", "opened": False}))
        return findings, notes

    if ext in (".p12", ".pfx"):
        try:
            key, cert, extra = pkcs12.load_key_and_certificates(data, None)
        except Exception:  # noqa: BLE001
            try:
                key, cert, extra = pkcs12.load_key_and_certificates(data, b"")
            except Exception:  # noqa: BLE001
                findings.append(Finding(SOURCE_KEY, "unknown", display, confidence="low",
                                        evidence="Password-protected PKCS#12 bundle (not opened)",
                                        detail={"role": "keystore", "opened": False}))
                return findings, notes
        for c in ([cert] if cert else []) + list(extra or []):
            findings.extend(cert_findings(c, display))
        if key is not None:
            alg, size, label = describe_public_key(key)
            findings.append(Finding(SOURCE_KEY, alg, display, key_size=size,
                                    evidence=f"Private key {label} in unprotected PKCS#12",
                                    detail={"role": "private key", "unprotected": True}))
        return findings, notes

    # PEM blocks
    blocks = PEM_BLOCK.findall(data) and list(PEM_BLOCK.finditer(data))
    if blocks:
        for m in blocks:
            kind = m.group(1).decode()
            blob = m.group(0)
            findings.extend(_pem_block(kind, blob, display, notes))
        return findings, notes

    # OpenSSH public keys / authorized_keys
    ssh_hits = SSH_PUB.findall(data)
    if ssh_hits:
        for algname, _b64 in ssh_hits:
            line = algname + b" " + _b64
            try:
                k = serialization.load_ssh_public_key(line)
                alg, size, label = describe_public_key(k)
            except Exception:  # noqa: BLE001
                alg, size, label = _ssh_name_to_alg(algname.decode()), None, algname.decode()
            if alg == "ec":
                alg = "ecdsa"
            findings.append(Finding(SOURCE_KEY, alg, display, key_size=size,
                                    evidence=f"SSH public key {label}",
                                    detail={"role": "ssh public key"}))
            if algname == b"ssh-dss":
                pass
        return findings, notes

    # DER certificate or CSR
    for loader, role in ((x509.load_der_x509_certificate, "cert"), (x509.load_der_x509_csr, "csr")):
        try:
            obj = loader(data)
        except Exception:  # noqa: BLE001
            continue
        if role == "cert":
            findings.extend(cert_findings(obj, display))
        else:
            alg, size, label = describe_public_key(obj.public_key())
            findings.append(Finding(SOURCE_CERT, "ecdsa" if alg == "ec" else alg, display, key_size=size,
                                    evidence=f"Certificate request {label}", detail={"role": "csr"}))
        return findings, notes

    if ext == ".ppk":
        m = re.search(rb"PuTTY-User-Key-File-\d+:\s*(\S+)", data)
        if m:
            alg = _ssh_name_to_alg(m.group(1).decode())
            findings.append(Finding(SOURCE_KEY, alg, display, evidence=f"PuTTY key {m.group(1).decode()}",
                                    detail={"role": "private key"}))
    return findings, notes


def _ssh_name_to_alg(name: str) -> str:
    n = name.lower()
    if "rsa" in n:
        return "rsa"
    if "dss" in n:
        return "dsa"
    if "ed25519" in n:
        return "ed25519"
    if "ecdsa" in n:
        return "ecdsa"
    if "mldsa" in n or "ml-dsa" in n:
        return "ml-dsa"
    return "unknown"


def _pem_block(kind: str, blob: bytes, display: str, notes: list[str]) -> list[Finding]:
    try:
        if kind in ("CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE"):
            return cert_findings(x509.load_pem_x509_certificate(blob), display)
        if kind in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
            csr = x509.load_pem_x509_csr(blob)
            alg, size, label = describe_public_key(csr.public_key())
            return [Finding(SOURCE_CERT, "ecdsa" if alg == "ec" else alg, display, key_size=size,
                            evidence=f"Certificate request {label} - {_name(csr.subject)}",
                            detail={"role": "csr"})]
        if kind in ("PUBLIC KEY", "RSA PUBLIC KEY"):
            k = serialization.load_pem_public_key(blob)
            alg, size, label = describe_public_key(k)
            return [Finding(SOURCE_KEY, alg, display, key_size=size, evidence=f"Public key {label}",
                            detail={"role": "public key"})]
        if kind == "ENCRYPTED PRIVATE KEY":
            return [Finding(SOURCE_KEY, "unknown", display, confidence="low",
                            evidence="Encrypted private key (algorithm not readable without password)",
                            detail={"role": "private key", "encrypted": True})]
        if kind.endswith("PRIVATE KEY"):
            hint = {"RSA PRIVATE KEY": "rsa", "EC PRIVATE KEY": "ec", "DSA PRIVATE KEY": "dsa"}.get(kind)
            if b"Proc-Type: 4,ENCRYPTED" in blob:
                return [Finding(SOURCE_KEY, hint or "unknown", display, confidence="medium",
                                evidence=f"Encrypted {kind.title()} (size not readable)",
                                detail={"role": "private key", "encrypted": True})]
            if kind == "OPENSSH PRIVATE KEY":
                try:
                    k = serialization.load_ssh_private_key(blob, None)
                except Exception:  # noqa: BLE001
                    return [Finding(SOURCE_KEY, "unknown", display, confidence="low",
                                    evidence="Passphrase-protected OpenSSH private key",
                                    detail={"role": "private key", "encrypted": True})]
            else:
                k = serialization.load_pem_private_key(blob, None)
            alg, size, label = describe_public_key(k)
            return [Finding(SOURCE_KEY, alg, display, key_size=size,
                            evidence=f"Unencrypted private key {label} stored in file",
                            detail={"role": "private key", "encrypted": False})]
        if kind == "DH PARAMETERS":
            p = serialization.load_pem_parameters(blob)
            return [Finding(SOURCE_KEY, "dh", display, key_size=p.parameter_numbers().p.bit_length(),
                            evidence="Diffie-Hellman parameters", detail={"role": "dh parameters"})]
        if kind == "EC PARAMETERS":
            return []
    except TypeError:
        return [Finding(SOURCE_KEY, "unknown", display, confidence="low",
                        evidence=f"Protected {kind.title()} (not opened)", detail={"role": "private key"})]
    except Exception as exc:  # noqa: BLE001
        notes.append(f"{display}: could not parse {kind} ({type(exc).__name__})")
    return []


def scan_path(root: str) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    notes: list[str] = []
    files = 0
    for path in iter_files(root):
        display = os.path.relpath(path, root) if os.path.isdir(root) else os.path.basename(path)
        f, n = scan_file(path, display)
        files += 1
        findings.extend(f)
        notes.extend(n)
    return findings, {"files_scanned": files, "errors": notes}
