"""Algorithm catalogue: how each algorithm stands against quantum and classical attacks.

Status values
-------------
QUANTUM_VULNERABLE   Broken by Shor's algorithm on a large quantum computer
                     (RSA, elliptic curves, Diffie-Hellman, DSA). Must be replaced.
QUANTUM_WEAKENED     Security reduced by Grover's algorithm (e.g. AES-128).
                     Move to larger key/output sizes.
CLASSICALLY_BROKEN   Already unsafe today, quantum or not (MD5, SHA-1, DES, RC4, ECB).
QUANTUM_SAFE         Considered safe with current knowledge (AES-256, SHA-256+, SHA-3).
PQC                  A NIST post-quantum algorithm or hybrid (ML-KEM, ML-DSA, SLH-DSA).

Function values
---------------
key_exchange / encryption are exposed to "harvest now, decrypt later": data
captured today can be decrypted once a quantum computer exists, so these are
the most urgent. signature risk starts only when such a computer exists, but
long-lived roots, firmware and documents still need early planning.
"""
from __future__ import annotations

from dataclasses import dataclass

QUANTUM_VULNERABLE = "quantum-vulnerable"
QUANTUM_WEAKENED = "quantum-weakened"
CLASSICALLY_BROKEN = "classically-broken"
QUANTUM_SAFE = "quantum-safe"
PQC = "post-quantum"
UNKNOWN = "unknown"

STATUS_LABELS = {
    CLASSICALLY_BROKEN: "Broken today",
    QUANTUM_VULNERABLE: "Quantum-vulnerable",
    QUANTUM_WEAKENED: "Quantum-weakened",
    QUANTUM_SAFE: "Quantum-safe",
    PQC: "Post-quantum ready",
    UNKNOWN: "Needs review",
}

KEY_EXCHANGE = "key_exchange"
ENCRYPTION = "encryption"
SIGNATURE = "signature"
HASH = "hash"
SYMMETRIC = "symmetric"
MAC = "mac"
PROTOCOL = "protocol"
MIXED = "key_exchange+signature"  # e.g. RSA used for both, or unspecified


@dataclass(frozen=True)
class Algorithm:
    name: str
    family: str
    status: str
    function: str
    replacement: str
    note: str = ""


def _a(name, family, status, function, replacement, note=""):
    return Algorithm(name, family, status, function, replacement, note)


# Canonical algorithm entries. Keys are lower-case canonical ids.
CATALOG: dict[str, Algorithm] = {
    # --- Public-key: broken by Shor -------------------------------------
    "rsa": _a("RSA", "RSA", QUANTUM_VULNERABLE, MIXED,
              "ML-KEM-768 for key exchange/encryption; ML-DSA-65 for signatures"),
    "rsa-enc": _a("RSA encryption", "RSA", QUANTUM_VULNERABLE, ENCRYPTION,
                  "ML-KEM-768 (hybrid with X25519 during transition)"),
    "rsa-sig": _a("RSA signature", "RSA", QUANTUM_VULNERABLE, SIGNATURE,
                  "ML-DSA-65 (or SLH-DSA for long-lived roots)"),
    "ecdsa": _a("ECDSA", "Elliptic curve", QUANTUM_VULNERABLE, SIGNATURE,
                "ML-DSA-65"),
    "ecdh": _a("ECDH", "Elliptic curve", QUANTUM_VULNERABLE, KEY_EXCHANGE,
               "X25519MLKEM768 hybrid, then ML-KEM-768"),
    "ec": _a("Elliptic curve (unspecified use)", "Elliptic curve", QUANTUM_VULNERABLE, MIXED,
             "ML-KEM-768 for key exchange; ML-DSA-65 for signatures"),
    "ed25519": _a("Ed25519", "Elliptic curve", QUANTUM_VULNERABLE, SIGNATURE, "ML-DSA-65"),
    "ed448": _a("Ed448", "Elliptic curve", QUANTUM_VULNERABLE, SIGNATURE, "ML-DSA-87"),
    "x25519": _a("X25519", "Elliptic curve", QUANTUM_VULNERABLE, KEY_EXCHANGE,
                 "X25519MLKEM768 hybrid"),
    "x448": _a("X448", "Elliptic curve", QUANTUM_VULNERABLE, KEY_EXCHANGE,
               "SecP384r1MLKEM1024 hybrid"),
    "dh": _a("Diffie-Hellman", "Finite-field DH", QUANTUM_VULNERABLE, KEY_EXCHANGE,
             "X25519MLKEM768 hybrid, then ML-KEM-768"),
    "dsa": _a("DSA", "DSA", QUANTUM_VULNERABLE, SIGNATURE, "ML-DSA-65",
              "DSA is also deprecated by FIPS 186-5"),
    "elgamal": _a("ElGamal", "Finite-field", QUANTUM_VULNERABLE, ENCRYPTION, "ML-KEM-768"),
    # --- Classically broken -----------------------------------------------
    "md5": _a("MD5", "Hash", CLASSICALLY_BROKEN, HASH, "SHA-256 or SHA3-256"),
    "md4": _a("MD4", "Hash", CLASSICALLY_BROKEN, HASH, "SHA-256 or SHA3-256"),
    "sha1": _a("SHA-1", "Hash", CLASSICALLY_BROKEN, HASH, "SHA-256 or SHA3-256",
               "Collisions are practical; unsafe for signatures and certificates"),
    "des": _a("DES", "Block cipher", CLASSICALLY_BROKEN, SYMMETRIC, "AES-256-GCM"),
    "3des": _a("Triple DES", "Block cipher", CLASSICALLY_BROKEN, SYMMETRIC, "AES-256-GCM",
               "Withdrawn by NIST after 2023"),
    "rc4": _a("RC4", "Stream cipher", CLASSICALLY_BROKEN, SYMMETRIC, "AES-256-GCM or ChaCha20-Poly1305"),
    "rc2": _a("RC2", "Block cipher", CLASSICALLY_BROKEN, SYMMETRIC, "AES-256-GCM"),
    "blowfish": _a("Blowfish", "Block cipher", CLASSICALLY_BROKEN, SYMMETRIC, "AES-256-GCM",
                   "64-bit block size"),
    "ecb": _a("ECB mode", "Cipher mode", CLASSICALLY_BROKEN, SYMMETRIC, "GCM mode",
              "Leaks patterns in the data"),
    "hmac-md5": _a("HMAC-MD5", "MAC", CLASSICALLY_BROKEN, MAC, "HMAC-SHA256"),
    "ssl3": _a("SSL 3.0", "Protocol", CLASSICALLY_BROKEN, PROTOCOL, "TLS 1.3"),
    "tls1.0": _a("TLS 1.0", "Protocol", CLASSICALLY_BROKEN, PROTOCOL, "TLS 1.3"),
    "tls1.1": _a("TLS 1.1", "Protocol", CLASSICALLY_BROKEN, PROTOCOL, "TLS 1.3"),
    # --- Weakened by Grover -------------------------------------------------
    "aes-128": _a("AES-128", "Block cipher", QUANTUM_WEAKENED, SYMMETRIC, "AES-256",
                  "Grover's algorithm halves effective strength"),
    "aes-192": _a("AES-192", "Block cipher", QUANTUM_WEAKENED, SYMMETRIC, "AES-256"),
    "sha224": _a("SHA-224", "Hash", QUANTUM_WEAKENED, HASH, "SHA-384 or SHA3-384"),
    "tls1.2": _a("TLS 1.2", "Protocol", QUANTUM_WEAKENED, PROTOCOL, "TLS 1.3 with hybrid ML-KEM",
                 "No standard post-quantum key exchange in TLS 1.2"),
    # --- Safe -----------------------------------------------------------------
    "aes": _a("AES (key size not detected)", "Block cipher", UNKNOWN, SYMMETRIC, "AES-256",
              "Confirm the key size is 256 bits"),
    "aes-256": _a("AES-256", "Block cipher", QUANTUM_SAFE, SYMMETRIC, "-"),
    "chacha20": _a("ChaCha20-Poly1305", "Stream cipher", QUANTUM_SAFE, SYMMETRIC, "-"),
    "sha256": _a("SHA-256", "Hash", QUANTUM_SAFE, HASH, "-"),
    "sha384": _a("SHA-384", "Hash", QUANTUM_SAFE, HASH, "-"),
    "sha512": _a("SHA-512", "Hash", QUANTUM_SAFE, HASH, "-"),
    "sha3": _a("SHA-3", "Hash", QUANTUM_SAFE, HASH, "-"),
    "hmac-sha256": _a("HMAC-SHA256", "MAC", QUANTUM_SAFE, MAC, "-"),
    "tls1.3": _a("TLS 1.3", "Protocol", QUANTUM_SAFE, PROTOCOL, "Enable hybrid ML-KEM groups",
                 "Safe protocol; key exchange group decides quantum safety"),
    # --- Post-quantum ---------------------------------------------------------
    "ml-kem": _a("ML-KEM (FIPS 203)", "Lattice", PQC, KEY_EXCHANGE, "-"),
    "ml-dsa": _a("ML-DSA (FIPS 204)", "Lattice", PQC, SIGNATURE, "-"),
    "slh-dsa": _a("SLH-DSA (FIPS 205)", "Hash-based", PQC, SIGNATURE, "-"),
    "fn-dsa": _a("FN-DSA / Falcon", "Lattice", PQC, SIGNATURE, "-"),
    "x25519mlkem768": _a("X25519MLKEM768 hybrid", "Hybrid", PQC, KEY_EXCHANGE, "-"),
    "secp256r1mlkem768": _a("SecP256r1MLKEM768 hybrid", "Hybrid", PQC, KEY_EXCHANGE, "-"),
    "secp384r1mlkem1024": _a("SecP384r1MLKEM1024 hybrid", "Hybrid", PQC, KEY_EXCHANGE, "-"),
    "hqc": _a("HQC", "Code-based", PQC, KEY_EXCHANGE, "-"),
    "x25519kyber768draft": _a("X25519Kyber768 (pre-standard draft)", "Hybrid", PQC, KEY_EXCHANGE,
                              "X25519MLKEM768", "Pre-standard draft; move to the final ML-KEM hybrid"),
    "tls-classical-kex": _a("Classical TLS key exchange only (ECDHE/DHE)", "Elliptic curve",
                            QUANTUM_VULNERABLE, KEY_EXCHANGE,
                            "Enable X25519MLKEM768 on the server or load balancer",
                            "Traffic recorded today can be decrypted later"),
}


def get(alg_id: str) -> Algorithm:
    return CATALOG.get(alg_id, Algorithm(alg_id, "Unknown", UNKNOWN, MIXED, "Review manually"))


def rsa_strength_note(bits: int | None) -> str:
    if not bits:
        return ""
    if bits < 2048:
        return f"{bits}-bit RSA is also below today's classical minimum (2048)"
    return ""
