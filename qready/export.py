"""Exports: CycloneDX 1.6 CBOM (JSON), findings CSV and raw JSON."""
from __future__ import annotations

import csv
import json
import uuid
from collections import defaultdict

from . import __version__
from . import catalog as C
from .models import ScanResult

PRIMITIVE = {
    "rsa": "pke", "rsa-enc": "pke", "rsa-sig": "signature", "ecdsa": "signature", "ed25519": "signature",
    "ed448": "signature", "dsa": "signature", "ecdh": "key-agree", "x25519": "key-agree", "x448": "key-agree",
    "dh": "key-agree", "ec": "other", "elgamal": "pke", "md5": "hash", "md4": "hash", "sha1": "hash",
    "sha224": "hash", "sha256": "hash", "sha384": "hash", "sha512": "hash", "sha3": "hash",
    "des": "block-cipher", "3des": "block-cipher", "aes": "block-cipher", "aes-128": "block-cipher",
    "aes-192": "block-cipher", "aes-256": "block-cipher", "rc2": "block-cipher", "blowfish": "block-cipher",
    "rc4": "stream-cipher", "chacha20": "ae", "ecb": "block-cipher", "hmac-md5": "mac", "hmac-sha256": "mac",
    "ml-kem": "kem", "ml-dsa": "signature", "slh-dsa": "signature", "fn-dsa": "signature", "hqc": "kem",
    "x25519mlkem768": "kem", "secp256r1mlkem768": "kem", "secp384r1mlkem1024": "kem",
    "x25519kyber768draft": "kem", "tls-classical-kex": "key-agree",
}
# Approximate NIST post-quantum security categories (0 = broken by a quantum computer).
NIST_LEVEL = {
    "aes-128": 1, "aes-192": 3, "aes-256": 5, "sha256": 2, "sha384": 4, "sha512": 5, "sha3": 2,
    "chacha20": 5, "ml-kem": 3, "ml-dsa": 3, "slh-dsa": 1, "fn-dsa": 1, "x25519mlkem768": 3,
    "secp256r1mlkem768": 3, "secp384r1mlkem1024": 5, "hqc": 1,
}
PROTOCOLS = {"tls1.0", "tls1.1", "tls1.2", "tls1.3", "ssl3"}


def to_cbom(result: ScanResult) -> dict:
    components = []
    groups: dict[tuple, list] = defaultdict(list)
    certs: dict[tuple, object] = {}
    for f in result.findings:
        if f.detail.get("role") == "certificate public key":
            certs[(f.location, f.detail.get("serial"))] = f
        groups[(f.algorithm_id, f.key_size)].append(f)

    for (alg_id, size), fs in sorted(groups.items(), key=lambda kv: kv[0][0]):
        alg = C.get(alg_id)
        ref = f"crypto/{alg_id}" + (f"-{size}" if size else "")
        occ = [{"location": f.location + (f":{f.line}" if f.line else ""),
                "additionalContext": f.evidence[:120]} for f in fs[:200]]
        if alg_id in PROTOCOLS:
            props = {"assetType": "protocol",
                     "protocolProperties": {"type": "tls", "version": alg.name.replace("TLS ", "").replace("SSL ", "")}}
        else:
            ap = {"primitive": PRIMITIVE.get(alg_id, "other"),
                  "nistQuantumSecurityLevel": NIST_LEVEL.get(alg_id, 0 if alg.status in (C.QUANTUM_VULNERABLE, C.CLASSICALLY_BROKEN) else None)}
            if size:
                ap["parameterSetIdentifier"] = str(size)
            ap = {k: v for k, v in ap.items() if v is not None}
            props = {"assetType": "algorithm", "algorithmProperties": ap}
        components.append({
            "type": "cryptographic-asset", "bom-ref": ref,
            "name": alg.name + (f" ({size}-bit)" if size else ""),
            "cryptoProperties": props,
            "evidence": {"occurrences": occ},
            "properties": [
                {"name": "qready:status", "value": C.STATUS_LABELS.get(alg.status, alg.status)},
                {"name": "qready:replacement", "value": alg.replacement},
                {"name": "qready:maxRiskScore", "value": str(max(f.risk_score for f in fs))},
                {"name": "qready:occurrences", "value": str(len(fs))},
            ],
        })
    for (loc, serial), f in certs.items():
        d = f.detail
        components.append({
            "type": "cryptographic-asset", "bom-ref": f"cert/{serial or uuid.uuid4().hex[:8]}",
            "name": d.get("subject") or loc,
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                "subjectName": d.get("subject"), "issuerName": d.get("issuer"),
                "notValidAfter": d.get("not_after"), "certificateFormat": "X.509"}},
            "evidence": {"occurrences": [{"location": loc}]},
            "properties": [{"name": "qready:publicKey", "value": d.get("key_label", "")}],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": result.scanned_at,
            "tools": {"components": [{"type": "application", "name": "CDS qready", "version": __version__}]},
            "component": {"type": "application", "name": result.client or "Assessed estate"},
        },
        "components": components,
    }


CSV_FIELDS = ["id", "priority", "risk_score", "status_label", "algorithm", "function", "key_size", "source",
              "location", "line", "confidence", "evidence", "replacement", "rationale"]


def write_csv(result: ScanResult, path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
        w.writeheader()
        for f in result.findings:
            w.writerow(f.to_dict())


def write_json(result: ScanResult, path: str) -> None:
    data = {
        "client": result.client, "scanned_at": result.scanned_at, "settings": result.settings,
        "stats": result.stats, "endpoints": [e.to_dict() for e in result.endpoints],
        "findings": [f.to_dict() for f in result.findings], "errors": result.errors,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, default=str)


def write_cbom(result: ScanResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(to_cbom(result), fh, indent=2, default=str)
