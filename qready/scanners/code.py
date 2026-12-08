"""Static code and configuration scanner.

Pattern rules per language detect calls to cryptographic APIs and map them to
catalogue entries. Rules favour API calls over bare words, so prose such as
"RSA" in a comment does not count unless it is in a recognised call. Lines that
look like comments are still reported, at low confidence, because commented-out
crypto often signals code that will come back.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Callable, Iterable

from ..models import SOURCE_CODE, SOURCE_CONFIG, Finding

LANG_EXT = {
    "java": {".java", ".kt", ".kts", ".scala", ".groovy"},
    "python": {".py"},
    "go": {".go"},
    "csharp": {".cs", ".vb"},
    "js": {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"},
    "c": {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".m", ".mm"},
    "php": {".php"},
    "ruby": {".rb"},
    "rust": {".rs"},
    "config": {".conf", ".cfg", ".cnf", ".ini", ".yaml", ".yml", ".properties", ".xml",
               ".json", ".toml", ".env", ".config", ".tf", ".hcl"},
}
EXT_LANG = {ext: lang for lang, exts in LANG_EXT.items() for ext in exts}
SPECIAL_FILES = {"sshd_config": "config", "ssh_config": "config", "nginx.conf": "config",
                 "httpd.conf": "config", "ssl.conf": "config", "openssl.cnf": "config",
                 "web.config": "config", "Dockerfile": "config"}

DEFAULT_SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", "venv", ".venv", "env",
                     "__pycache__", "dist", "build", "target", "bin", "obj", ".idea",
                     ".vscode", ".gradle", ".tox", ".mypy_cache", "site-packages", "Pods"}
MAX_FILE_BYTES = 2_000_000

COMMENT_RE = re.compile(r"^\s*(//|#|\*|/\*|--|;|<!--|')")


@dataclass
class Rule:
    langs: set[str]
    pattern: re.Pattern
    alg: str | Callable[[re.Match], str | None]
    confidence: str = "high"
    size_group: str | None = None   # named group holding a key size
    label: str = ""


def R(langs, pattern, alg, confidence="high", size_group=None, flags=re.IGNORECASE, label=""):
    if isinstance(langs, str):
        langs = {langs}
    return Rule(set(langs), re.compile(pattern, flags), alg, confidence, size_group, label)


CODE_LANGS = {"java", "python", "go", "csharp", "js", "c", "php", "ruby", "rust"}
ALL = CODE_LANGS | {"config"}


def _norm_cipher(name: str) -> str | None:
    n = name.lower().replace("_", "-")
    if n.startswith("desede") or "3des" in n or "des-ede" in n or "tripledes" in n:
        return "3des"
    if n.startswith("des"):
        return "des"
    if n.startswith("rc4") or n.startswith("arcfour") or n.startswith("arc4"):
        return "rc4"
    if n.startswith("rc2"):
        return "rc2"
    if n.startswith("blowfish") or n.startswith("bf-"):
        return "blowfish"
    if "/ecb" in n or n.endswith("-ecb") or "-ecb-" in n:
        return "ecb"
    if n.startswith("rsa"):
        return "rsa-enc"
    if n.startswith("aes"):
        m = re.search(r"aes-?(128|192|256)", n)
        if m:
            return f"aes-{m.group(1)}"
        return "aes"
    if n.startswith("chacha20"):
        return "chacha20"
    return None


def _norm_hash(name: str) -> str | None:
    n = name.lower().replace("_", "").replace("-", "")
    if n in ("md5",):
        return "md5"
    if n in ("md4",):
        return "md4"
    if n in ("sha1", "sha"):
        return "sha1"
    if n == "sha224":
        return "sha224"
    if n in ("sha256",):
        return "sha256"
    if n in ("sha384",):
        return "sha384"
    if n in ("sha512",):
        return "sha512"
    if n.startswith("sha3"):
        return "sha3"
    return None


def _norm_keyalg(name: str) -> str | None:
    n = name.lower().replace("_", "").replace("-", "")
    return {
        "rsa": "rsa", "rsaoaep": "rsa-enc", "rsapss": "rsa-sig", "rsassapkcs1v15": "rsa-sig",
        "ec": "ec", "ecdsa": "ecdsa", "ecdh": "ecdh", "dh": "dh", "diffiehellman": "dh",
        "dsa": "dsa", "ed25519": "ed25519", "ed448": "ed448", "x25519": "x25519",
        "x448": "x448", "eddsa": "ed25519", "xdh": "x25519",
        "mlkem": "ml-kem", "mldsa": "ml-dsa", "slhdsa": "slh-dsa",
        "mlkem512": "ml-kem", "mlkem768": "ml-kem", "mlkem1024": "ml-kem",
        "mldsa44": "ml-dsa", "mldsa65": "ml-dsa", "mldsa87": "ml-dsa",
    }.get(n)


def _sig_combo(name: str) -> str | None:
    n = name.lower()
    if "withrsa" in n or n.startswith("rs") and n[2:].isdigit() or n.startswith("ps") and n[2:].isdigit():
        return "rsa-sig"
    if "withecdsa" in n or (n.startswith("es") and n[2:].isdigit()):
        return "ecdsa"
    if "withdsa" in n:
        return "dsa"
    if n == "eddsa":
        return "ed25519"
    if n.startswith("hs") and n[2:].isdigit():
        return "hmac-sha256"
    if n == "none":
        return None
    return None


_PROTO = {"sslv3": "ssl3", "tlsv1": "tls1.0", "tlsv1.0": "tls1.0", "tlsv1.1": "tls1.1"}


def _protocols(value: str) -> list[str]:
    out = []
    for tok in re.split(r"[\s,]+", value):
        t = tok.strip().lower()
        if not t or t.startswith("-") or t.startswith("!"):
            continue
        t = t.lstrip("+")
        if t in _PROTO:
            out.append(_PROTO[t])
    return out


def _weak_ciphers(value: str) -> list[str]:
    out = []
    for tok in re.split(r"[:\s,\"']+", value):
        t = tok.strip().upper()
        if not t or t[0] in "!-":
            continue
        t = t.lstrip("+")
        if "RC4" in t:
            out.append("rc4")
        elif "DES-CBC3" in t or "3DES" in t or "DES_EDE" in t:
            out.append("3des")
        elif t.startswith("DES-") or "_DES_" in t:
            out.append("des")
        elif t.endswith("-MD5") or t.endswith("_MD5"):
            out.append("md5")
    return sorted(set(out))


_SSH = {
    "ssh-rsa": ["rsa-sig", "sha1"], "ssh-dss": ["dsa", "sha1"],
    "rsa-sha2-256": ["rsa-sig"], "rsa-sha2-512": ["rsa-sig"],
    "ssh-ed25519": ["ed25519"], "ssh-ed448": ["ed448"],
    "ecdsa-sha2-nistp256": ["ecdsa"], "ecdsa-sha2-nistp384": ["ecdsa"], "ecdsa-sha2-nistp521": ["ecdsa"],
    "diffie-hellman-group1-sha1": ["dh", "sha1"], "diffie-hellman-group14-sha1": ["dh", "sha1"],
    "diffie-hellman-group-exchange-sha1": ["dh", "sha1"],
    "diffie-hellman-group14-sha256": ["dh"], "diffie-hellman-group16-sha512": ["dh"],
    "diffie-hellman-group18-sha512": ["dh"], "diffie-hellman-group-exchange-sha256": ["dh"],
    "curve25519-sha256": ["x25519"], "curve25519-sha256@libssh.org": ["x25519"],
    "ecdh-sha2-nistp256": ["ecdh"], "ecdh-sha2-nistp384": ["ecdh"], "ecdh-sha2-nistp521": ["ecdh"],
    "mlkem768x25519-sha256": ["x25519mlkem768"], "sntrup761x25519-sha512": ["ml-kem"],
    "sntrup761x25519-sha512@openssh.com": ["ml-kem"],
}


def _ssh_algs(value: str) -> list[str]:
    out: list[str] = []
    for tok in re.split(r"[\s,]+", value):
        t = tok.strip().lower().lstrip("+^")
        if not t or t.startswith("-") or t.startswith("!"):
            continue
        t = re.sub(r"-cert-v01@openssh\.com$", "", t)
        out.extend(_SSH.get(t, []))
    return list(dict.fromkeys(out))


def _g(group: str, fn):
    return lambda m: fn(m.group(group))


RULES: list[Rule] = [
    # ---------------- Java / JVM ----------------
    R("java", r'KeyPairGenerator\.getInstance\(\s*"(?P<a>[\w-]+)"', _g("a", _norm_keyalg)),
    R("java", r'KeyFactory\.getInstance\(\s*"(?P<a>[\w-]+)"', _g("a", _norm_keyalg)),
    R("java", r'KeyAgreement\.getInstance\(\s*"(?P<a>[\w-]+)"', _g("a", _norm_keyalg)),
    R("java", r'Cipher\.getInstance\(\s*"(?P<a>[\w/-]+)"', _g("a", _norm_cipher)),
    R("java", r'MessageDigest\.getInstance\(\s*"(?P<a>[\w-]+)"', _g("a", _norm_hash)),
    R("java", r'Signature\.getInstance\(\s*"(?P<a>[\w-]+)"', _g("a", _sig_combo)),
    R("java", r'Mac\.getInstance\(\s*"Hmac(?P<a>MD5|SHA1)"',
      lambda m: "hmac-md5" if m.group("a").upper() == "MD5" else "sha1"),
    R("java", r'KeyGenerator\.getInstance\(\s*"(?P<a>DESede|DES|RC4|RC2|Blowfish|ARCFOUR)"', _g("a", _norm_cipher)),
    R("java", r'Signature\.getInstance\(\s*"(?P<a>SHA1|SHA|MD5|MD2)with', lambda m: "md5" if m.group("a").upper().startswith("MD") else "sha1"),
    R("java", r'Cipher\.getInstance\(\s*"[\w-]+/ECB/', "ecb"),
    R("java", r'Cipher\.getInstance\(\s*"(?:AES|DES|DESede)"\s*\)', "ecb", label="Java default mode is ECB"),
    R("java", r'new\s+ECGenParameterSpec\(\s*"(?P<c>[\w-]+)"', "ec"),
    R("java", r'DigestUtils\.(?P<a>md5|sha1)(Hex)?\(', _g("a", _norm_hash)),
    # ---------------- Python ----------------
    R("python", r'\brsa\.generate_private_key\((?:[^)]*key_size\s*=\s*(?P<size>\d+))?', "rsa", size_group="size"),
    R("python", r'\bec\.generate_private_key\(', "ec"),
    R("python", r'\bec\.(?:SECP\d+R1|SECP256K1|BrainpoolP\d+R1)\b', "ec", "medium"),
    R("python", r'\bec\.ECDH\(\)', "ecdh"),
    R("python", r'\bec\.ECDSA\(', "ecdsa"),
    R("python", r'\bdsa\.generate_private_key\(', "dsa"),
    R("python", r'\bdh\.generate_parameters\(', "dh"),
    R("python", r'\bEd25519PrivateKey\b', "ed25519"),
    R("python", r'\bEd448PrivateKey\b', "ed448"),
    R("python", r'\bX25519PrivateKey\b', "x25519"),
    R("python", r'\bX448PrivateKey\b', "x448"),
    R("python", r'\bpadding\.(?:OAEP|PKCS1v15)\(', "rsa", "medium"),
    R("python", r'\bhashlib\.(?P<a>md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+)\(', _g("a", _norm_hash)),
    R("python", r'\bhashlib\.new\(\s*[\'"](?P<a>md5|sha1|md4)[\'"]', _g("a", _norm_hash)),
    R("python", r'\bhashes\.(?P<a>MD5|SHA1|SHA224)\(', _g("a", _norm_hash)),
    R("python", r'\balgorithms\.(?P<a>TripleDES|ARC4|Blowfish|CAST5|IDEA)\(',
      lambda m: {"tripledes": "3des", "arc4": "rc4", "blowfish": "blowfish"}.get(m.group("a").lower(), "3des")),
    R("python", r'\bmodes\.ECB\(', "ecb"),
    R("python", r'\bfrom\s+Crypto(?:dome)?\.PublicKey\s+import\s+(?P<a>RSA|DSA|ECC|ElGamal)',
      lambda m: {"rsa": "rsa", "dsa": "dsa", "ecc": "ec", "elgamal": "elgamal"}[m.group("a").lower()]),
    R("python", r'\bfrom\s+Crypto(?:dome)?\.Cipher\s+import\s+(?P<a>DES3|DES|ARC4|Blowfish|ARC2)\b',
      lambda m: {"des3": "3des", "des": "des", "arc4": "rc4", "blowfish": "blowfish", "arc2": "rc2"}[m.group("a").lower()]),
    R("python", r'\bAES\.MODE_ECB\b', "ecb"),
    R("python", r'\b(?:RSA|rsa)\.(?:generate|newkeys)\((?P<size>\d+)', "rsa", size_group="size"),
    R("python", r'\bparamiko\.(?P<a>RSAKey|DSSKey|ECDSAKey|Ed25519Key)\b',
      lambda m: {"rsakey": "rsa", "dsskey": "dsa", "ecdsakey": "ecdsa", "ed25519key": "ed25519"}[m.group("a").lower()]),
    R("python", r'\bssl\.PROTOCOL_(?P<a>TLSv1_1|TLSv1|SSLv3|SSLv23)\b',
      lambda m: {"tlsv1": "tls1.0", "tlsv1_1": "tls1.1", "sslv3": "ssl3"}.get(m.group("a").lower())),
    # ---------------- Go ----------------
    R("go", r'"crypto/(?P<a>rsa|ecdsa|ecdh|elliptic|dsa|md5|sha1|des|rc4|ed25519|mlkem)"',
      lambda m: {"rsa": "rsa", "ecdsa": "ecdsa", "ecdh": "ecdh", "elliptic": "ec", "dsa": "dsa",
                 "md5": "md5", "sha1": "sha1", "des": "des", "rc4": "rc4", "ed25519": "ed25519",
                 "mlkem": "ml-kem"}[m.group("a")]),
    R("go", r'\brsa\.GenerateKey\([^,]+,\s*(?P<size>\d+)', "rsa", size_group="size"),
    R("go", r'\bdes\.NewTripleDESCipher\(', "3des"),
    R("go", r'\btls\.VersionTLS1(?P<a>0|1)\b', lambda m: "tls1.0" if m.group("a") == "0" else "tls1.1"),
    R("go", r'\btls\.X25519MLKEM768\b', "x25519mlkem768"),
    R("go", r'"github\.com/cloudflare/circl/(?:kem|sign)/(?P<a>mlkem|mldsa|kyber|dilithium)',
      lambda m: "ml-kem" if m.group("a") in ("mlkem", "kyber") else "ml-dsa"),
    # ---------------- C# / .NET ----------------
    R("csharp", r'\b(?P<a>RSA|ECDsa|ECDiffieHellman|DSA)\.Create\((?P<size>\d+)?',
      lambda m: {"rsa": "rsa", "ecdsa": "ecdsa", "ecdiffiehellman": "ecdh", "dsa": "dsa"}[m.group("a").lower()],
      size_group="size"),
    R("csharp", r'\bnew\s+(?P<a>RSACryptoServiceProvider|RSACng|DSACryptoServiceProvider|ECDsaCng|ECDiffieHellmanCng)\((?P<size>\d+)?',
      lambda m: {"rsacryptoserviceprovider": "rsa", "rsacng": "rsa", "dsacryptoserviceprovider": "dsa",
                 "ecdsacng": "ecdsa", "ecdiffiehellmancng": "ecdh"}[m.group("a").lower()], size_group="size"),
    R("csharp", r'\.Get(?P<a>RSA|ECDsa|DSA)(?:Private|Public)Key\(',
      lambda m: {"rsa": "rsa", "ecdsa": "ecdsa", "dsa": "dsa"}[m.group("a").lower()], "medium"),
    R("csharp", r'\b(?P<a>MD5|SHA1)(?:\.Create\(|CryptoServiceProvider|Managed|\.HashData\()',
      _g("a", _norm_hash)),
    R("csharp", r'\b(?P<a>TripleDES|DES|RC2)(?:\.Create\(|CryptoServiceProvider)',
      lambda m: {"tripledes": "3des", "des": "des", "rc2": "rc2"}[m.group("a").lower()]),
    R("csharp", r'\bCipherMode\.ECB\b', "ecb"),
    R("csharp", r'\.KeySize\s*=\s*(?P<a>128|192)\b', lambda m: f"aes-{m.group('a')}", "medium", label="symmetric key size"),
    R("csharp", r'\bHMACMD5\b', "hmac-md5"),
    R("csharp", r'\bSslProtocols\.(?P<a>Tls11|Tls|Ssl3)\b',
      lambda m: {"tls": "tls1.0", "tls11": "tls1.1", "ssl3": "ssl3"}[m.group("a").lower()]),
    R("csharp", r'\bSecurityAlgorithms\.(?P<a>RsaSha\d+|EcdsaSha\d+|RsaSsaPssSha\d+)\b',
      lambda m: "ecdsa" if m.group("a").lower().startswith("ecdsa") else "rsa-sig"),
    R("csharp", r'\b(?P<a>MLKem|MLDsa|SlhDsa)\.(?:Generate|Import)',
      lambda m: {"mlkem": "ml-kem", "mldsa": "ml-dsa", "slhdsa": "slh-dsa"}[m.group("a").lower()]),
    # ---------------- JavaScript / TypeScript ----------------
    R("js", r'generateKeyPair(?:Sync)?\(\s*[\'"](?P<a>rsa|rsa-pss|ec|dsa|dh|ed25519|ed448|x25519|x448|ml-kem-\d+|ml-dsa-\d+)[\'"]'
             r'(?:[^)]{0,200}?modulusLength\s*:\s*(?P<size>\d+))?',
      lambda m: _norm_keyalg(re.sub(r"-\d+$", "", m.group("a"))) or "rsa", size_group="size",
      flags=re.IGNORECASE | re.DOTALL),
    R("js", r'createHash\(\s*[\'"](?P<a>md5|sha1|md4|sha224|sha256|sha384|sha512|sha3-\d+)[\'"]', _g("a", _norm_hash)),
    R("js", r'createHmac\(\s*[\'"]md5[\'"]', "hmac-md5"),
    R("js", r'create(?:Cipheriv|Decipheriv|Cipher|Decipher)\(\s*[\'"](?P<a>[\w-]+)[\'"]', _g("a", _norm_cipher)),
    R("js", r'\bcreateECDH\(', "ecdh"),
    R("js", r'\bcreate(?:DiffieHellman|DiffieHellmanGroup)\(', "dh"),
    R("js", r'\bpublicEncrypt\(|\bprivateDecrypt\(', "rsa-enc", "medium"),
    R("js", r'name\s*:\s*[\'"](?P<a>RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|Ed25519|X25519)[\'"]',
      _g("a", _norm_keyalg)),
    R("js", r'\bpki\.rsa\.generateKeyPair\(\s*(?:\{\s*bits\s*:\s*)?(?P<size>\d+)?', "rsa", size_group="size"),
    R("js", r'\bCryptoJS\.(?P<a>MD5|SHA1|DES|TripleDES|RC4)\b',
      lambda m: {"md5": "md5", "sha1": "sha1", "des": "des", "tripledes": "3des", "rc4": "rc4"}[m.group("a").lower()]),
    R("js", r'\bsecureProtocol\s*:\s*[\'"](?P<a>TLSv1_method|TLSv1_1_method|SSLv3_method)[\'"]',
      lambda m: {"tlsv1_method": "tls1.0", "tlsv1_1_method": "tls1.1", "sslv3_method": "ssl3"}[m.group("a").lower()]),
    # ---------------- JWT (any language, incl. config) ----------------
    R(ALL, r'\b(?:alg|algorithm|algorithms|signingAlgorithm)[\'"]?\s*[:=]\s*\[?\s*[\'"](?P<a>RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES384|ES512|EdDSA)[\'"]',
      _g("a", _sig_combo), "medium", flags=re.IGNORECASE, label="JWT algorithm"),
    # ---------------- C / C++ (OpenSSL, mbedTLS, liboqs) ----------------
    R("c", r'\bRSA_generate_key(?:_ex)?\s*\([^,]*,\s*(?P<size>\d+)?', "rsa", size_group="size"),
    R("c", r'\bEVP_PKEY_(?P<a>RSA|EC|DH|DSA|ED25519|X25519|ED448|X448)\b', _g("a", _norm_keyalg)),
    R("c", r'\bEVP_PKEY_CTX_new_from_name\([^,]*,\s*"(?P<a>RSA|EC|DH|DSA|ED25519|X25519|ML-KEM-\d+|ML-DSA-\d+)"',
      lambda m: _norm_keyalg(re.sub(r"-\d+$", "", m.group("a")))),
    R("c", r'\bEC_KEY_new_by_curve_name\(', "ec"),
    R("c", r'\bECDSA_(?:sign|do_sign|verify)\b', "ecdsa"),
    R("c", r'\bECDH_compute_key\b', "ecdh"),
    R("c", r'\bDH_(?:generate_key|compute_key)\b', "dh"),
    R("c", r'\bDSA_(?:generate_key|sign)\b', "dsa"),
    R("c", r'\bEVP_(?P<a>md5|md4|sha1|sha224)\s*\(', _g("a", _norm_hash)),
    R("c", r'\b(?:MD5|SHA1)_(?:Init|Update|Final)\b|\b(?:MD5|SHA1)\s*\(',
      lambda m: "md5" if m.group(0).upper().startswith("MD5") else "sha1", "medium"),
    R("c", r'\bEVP_(?P<a>des_ede3?_\w+|des_\w+|rc4\w*|rc2_\w+|bf_\w+|aes_(?:128|192|256)_\w+)\s*\(',
      lambda m: _norm_cipher(m.group("a").replace("_", "-"))),
    R("c", r'\bmbedtls_(?P<a>rsa|ecdsa|ecdh|dhm|md5|sha1|des)_',
      lambda m: {"rsa": "rsa", "ecdsa": "ecdsa", "ecdh": "ecdh", "dhm": "dh", "md5": "md5",
                 "sha1": "sha1", "des": "des"}[m.group("a")]),
    R("c", r'\bOQS_(?P<a>KEM|SIG)_', lambda m: "ml-kem" if m.group("a") == "KEM" else "ml-dsa"),
    R("c", r'\b(?:TLS1_VERSION|TLS1_1_VERSION|SSL3_VERSION)\b',
      lambda m: {"TLS1_VERSION": "tls1.0", "TLS1_1_VERSION": "tls1.1", "SSL3_VERSION": "ssl3"}[m.group(0)],
      flags=0),
    # ---------------- PHP ----------------
    R("php", r'OPENSSL_KEYTYPE_(?P<a>RSA|EC|DSA|DH)\b', _g("a", _norm_keyalg)),
    R("php", r'[\'"]private_key_bits[\'"]\s*=>\s*(?P<size>\d+)', "rsa", "medium", "size"),
    R("php", r'\b(?P<a>md5|sha1)\s*\(', _g("a", _norm_hash), "medium"),
    R("php", r'\bhash\(\s*[\'"](?P<a>md5|sha1|md4)[\'"]', _g("a", _norm_hash)),
    R("php", r'\bopenssl_(?:encrypt|decrypt)\([^,]+,\s*[\'"](?P<a>[\w-]+)[\'"]', _g("a", _norm_cipher)),
    R("php", r'\bmcrypt_\w+\(', "3des", "medium", label="mcrypt (removed in PHP 7.2)"),
    R("php", r'\bopenssl_(?:public_encrypt|private_decrypt)\(', "rsa-enc"),
    R("php", r'\bopenssl_sign\(', "rsa-sig", "medium"),
    # ---------------- Ruby ----------------
    R("ruby", r'OpenSSL::PKey::(?P<a>RSA|EC|DSA|DH)\b(?:\.(?:new|generate)\((?P<size>\d+))?',
      _g("a", _norm_keyalg), size_group="size"),
    R("ruby", r'\bDigest::(?P<a>MD5|SHA1)\b', _g("a", _norm_hash)),
    R("ruby", r'OpenSSL::Cipher\.new\(\s*[\'"](?P<a>[\w-]+)[\'"]', _g("a", _norm_cipher)),
    # ---------------- Rust ----------------
    R("rust", r'\buse\s+(?P<a>rsa|p256|p384|k256|ed25519_dalek|x25519_dalek|md5|sha1|des|ml_kem|pqcrypto_\w+)\b',
      lambda m: {"rsa": "rsa", "p256": "ec", "p384": "ec", "k256": "ec", "ed25519_dalek": "ed25519",
                 "x25519_dalek": "x25519", "md5": "md5", "sha1": "sha1", "des": "des",
                 "ml_kem": "ml-kem"}.get(m.group("a"), "ml-kem" if "kyber" in m.group("a") or "mlkem" in m.group("a") else "ml-dsa")),
    R("rust", r'\bRsaPrivateKey::new\([^,]+,\s*(?P<size>\d+)', "rsa", size_group="size"),
    # ---------------- Configuration files ----------------
    R("config", r'^\s*(?:ssl_protocols|SSLProtocol)\b(?P<v>[^;\n]*)', lambda m: _protocols(m.group("v")),
      label="TLS protocols enabled", flags=re.IGNORECASE | re.MULTILINE),
    R("config", r'^\s*(?:ssl_ciphers|SSLCipherSuite|ssl_cipher_suites|ciphers?)\b\s*[=:]?\s*(?P<v>[^;\n]*)',
      lambda m: _weak_ciphers(m.group("v")), "medium", label="cipher suites allowed",
      flags=re.IGNORECASE | re.MULTILINE),
    R("config", r'^\s*(?:KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|'
                r'HostbasedAcceptedAlgorithms|CASignatureAlgorithms)\b(?P<v>[^\n]*)',
      lambda m: _ssh_algs(m.group("v")), label="SSH algorithms", flags=re.IGNORECASE | re.MULTILINE),
    R("config", r'\b(?:min_?tls_?version|minimum_?tls_?version|tls_?min_?version|MinimumProtocolVersion)\b[\'"]?\s*[:=]\s*[\'"]?(?P<a>TLS_?1(?:[._]0)?|TLSv1(?:\.0)?|1\.0|TLS1_1|TLSv1\.1|1\.1|TLS_?1[._]1)\b(?![._]?[23])',
      lambda m: "tls1.1" if m.group("a").replace("_", ".").endswith("1.1") else "tls1.0",
      "medium", label="minimum TLS version"),
    R("config", r'\b(?:key_?size|keySize|key_?length|keyLength|rsa_?bits|bits)\b[\'"]?\s*[:=]\s*[\'"]?(?P<size>512|768|1024)\b',
      "rsa", "low", "size", label="small key size setting"),
    R("config", r'\bdefault_md\s*=\s*(?P<a>md5|sha1)\b', _g("a", _norm_hash), label="OpenSSL default digest"),
    R("config", r'\bGroups\s*=\s*[^\n]*\b(?P<a>X25519MLKEM768|MLKEM768|SecP256r1MLKEM768)\b', "x25519mlkem768",
      label="OpenSSL hybrid group enabled"),
    # ---------------- Post-quantum (any language) ----------------
    R(ALL, r'\b(?P<a>ML[-_]?KEM[-_]?(?:512|768|1024)?|Kyber(?:512|768|1024)?|CRYSTALS[-_]Kyber)\b',
      lambda m: "ml-kem", "medium", label="post-quantum KEM reference"),
    R(ALL, r'\b(?P<a>ML[-_]?DSA[-_]?(?:44|65|87)?|Dilithium[235]?|CRYSTALS[-_]Dilithium)\b',
      lambda m: "ml-dsa", "medium", label="post-quantum signature reference"),
    R(ALL, r'\b(?:SLH[-_]?DSA|SPHINCS\+?)\b', "slh-dsa", "medium", label="post-quantum signature reference"),
    R(ALL, r'\bliboqs\b|\boqs\.(?:KeyEncapsulation|Signature)\b', "ml-kem", "medium", label="Open Quantum Safe"),
]


def iter_files(root: str, include_deps: bool = False, skip_dirs: Iterable[str] = ()) -> Iterable[tuple[str, str]]:
    skip = set(skip_dirs) | (set() if include_deps else DEFAULT_SKIP_DIRS)
    if include_deps:
        skip = set(skip_dirs) | {".git", ".hg", ".svn", "__pycache__"}
    if os.path.isfile(root):
        lang = _lang_of(root)
        if lang:
            yield root, lang
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip and not d.startswith(".") or d in (".github",)]
        for fn in filenames:
            path = os.path.join(dirpath, fn)
            lang = _lang_of(path)
            if lang:
                yield path, lang


def _lang_of(path: str) -> str | None:
    base = os.path.basename(path)
    if base in SPECIAL_FILES:
        return SPECIAL_FILES[base]
    if base.endswith((".min.js", ".lock")) or base in ("package-lock.json", "yarn.lock"):
        return None
    _, ext = os.path.splitext(base)
    return EXT_LANG.get(ext.lower())


def _rules_for(lang: str) -> list[Rule]:
    return [r for r in RULES if lang in r.langs]


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def scan_text(text: str, path: str, lang: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()
    lines = text.splitlines()
    for rule in _rules_for(lang):
        for m in rule.pattern.finditer(text):
            res = rule.alg(m) if callable(rule.alg) else rule.alg
            algs = res if isinstance(res, list) else [res]
            line_no = _line_of(text, m.start())
            for alg in algs:
                if not alg or (line_no, alg) in seen:
                    continue
                seen.add((line_no, alg))
                findings.append(_make(rule, m, alg, lang, path, line_no, lines))
    return _dedupe_generic(findings)


def _make(rule: Rule, m: re.Match, alg: str, lang: str, path: str, line_no: int,
          lines: list[str]) -> Finding:
    line_text = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
    in_comment = bool(COMMENT_RE.match(line_text))
    conf = "low" if in_comment else rule.confidence
    size = None
    if rule.size_group:
        try:
            v = m.group(rule.size_group)
            size = int(v) if v else None
        except (IndexError, ValueError):
            size = None
    if alg == "rsa" and size is None:
        size = _nearby_rsa_size(lines, line_no)
    return Finding(
        source=SOURCE_CONFIG if lang == "config" else SOURCE_CODE,
        algorithm_id=alg,
        location=path,
        line=line_no,
        evidence=line_text.strip()[:200],
        key_size=size,
        confidence=conf,
        detail={"language": lang, "rule": rule.label or rule.pattern.pattern[:60],
                "in_comment": in_comment},
    )


_SIZE_NEAR = re.compile(r'\b(?:key_?size|modulusLength|bits|initialize|KeySize)\b\s*[=:(]\s*(\d{3,5})', re.I)


def _nearby_rsa_size(lines: list[str], line_no: int) -> int | None:
    for i in range(line_no - 1, min(len(lines), line_no + 4)):
        m = _SIZE_NEAR.search(lines[i])
        if m:
            return int(m.group(1))
    return None


def _dedupe_generic(findings: list[Finding]) -> list[Finding]:
    """Drop a generic 'rsa'/'ec' hit when a more specific hit exists on the same line."""
    specific = {(f.line, f.algorithm.family) for f in findings if f.algorithm_id not in ("rsa", "ec")}
    out = []
    for f in findings:
        if f.algorithm_id in ("rsa", "ec") and (f.line, f.algorithm.family) in specific:
            continue
        out.append(f)
    return out


def scan_path(root: str, include_deps: bool = False, skip_dirs: Iterable[str] = ()) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    files = 0
    langs: dict[str, int] = {}
    errors: list[str] = []
    for path, lang in iter_files(root, include_deps, skip_dirs):
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                continue
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError as exc:
            errors.append(f"{path}: {exc}")
            continue
        files += 1
        langs[lang] = langs.get(lang, 0) + 1
        rel = os.path.relpath(path, root) if os.path.isdir(root) else os.path.basename(path)
        findings.extend(scan_text(text, rel, lang))
    return findings, {"files_scanned": files, "languages": langs, "errors": errors}
