import os

import pytest

from qready.scanners.code import scan_path, scan_text

HERE = os.path.dirname(__file__)
DEMO = os.path.join(HERE, "..", "samples", "demo-bank")


def algs(text, lang):
    return {(f.line, f.algorithm_id) for f in scan_text(text, "x", lang)}


@pytest.mark.parametrize("lang,text,expected", [
    ("java", 'KeyPairGenerator.getInstance("RSA");', "rsa"),
    ("java", 'Signature.getInstance("SHA256withECDSA")', "ecdsa"),
    ("java", 'Cipher.getInstance("AES")', "ecb"),
    ("java", 'MessageDigest.getInstance("SHA-256")', "sha256"),
    ("python", "hashlib.md5(b'x')", "md5"),
    ("python", "rsa.generate_private_key(public_exponent=65537, key_size=2048)", "rsa"),
    ("python", "X25519PrivateKey.generate()", "x25519"),
    ("go", 'import "crypto/des"', "des"),
    ("go", "tls.X25519MLKEM768", "x25519mlkem768"),
    ("csharp", "var r = RSA.Create(2048);", "rsa"),
    ("csharp", "SHA1.Create()", "sha1"),
    ("js", "crypto.createHash('md5')", "md5"),
    ("js", "crypto.generateKeyPairSync('ec', {namedCurve:'P-256'})", "ec"),
    ("js", "subtle.generateKey({name: 'ECDH', namedCurve: 'P-256'}, true, ['deriveKey'])", "ecdh"),
    ("c", "EVP_des_ede3_cbc()", "3des"),
    ("c", "EVP_PKEY_CTX_new_from_name(NULL, \"ML-KEM-768\", NULL)", "ml-kem"),
    ("php", "openssl_encrypt($d, 'des-ede3-cbc', $k)", "3des"),
    ("ruby", "OpenSSL::PKey::RSA.new(2048)", "rsa"),
    ("rust", "use rsa::RsaPrivateKey;", "rsa"),
    ("config", "ssl_protocols TLSv1.2 TLSv1.3;", None),
    ("config", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1", None),
    ("config", "KexAlgorithms mlkem768x25519-sha256", "x25519mlkem768"),
])
def test_rules(lang, text, expected):
    found = {a for _, a in algs(text, lang)}
    if expected is None:
        assert not found & {"tls1.0", "tls1.1", "ssl3"}, found
    else:
        assert expected in found, found


def test_rsa_key_size_extracted():
    fs = scan_text("rsa.generate_private_key(public_exponent=65537, key_size=1024)", "a.py", "python")
    assert fs[0].key_size == 1024


def test_comment_is_low_confidence():
    fs = scan_text("// crypto.createHash('md5')", "a.js", "js")
    assert fs and fs[0].confidence == "low"


def test_negated_ciphers_ignored():
    found = {a for _, a in algs("ssl_ciphers HIGH:!RC4:!3DES:!MD5;", "config")}
    assert not found, found


def test_demo_repo_finds_every_planted_issue():
    fs, info = scan_path(DEMO)
    got = {(f.location.replace(os.sep, "/"), f.algorithm_id) for f in fs}
    planted = {
        ("payments-java/src/PaymentSigner.java", "rsa"),
        ("payments-java/src/PaymentSigner.java", "sha1"),
        ("payments-java/src/PaymentSigner.java", "3des"),
        ("payments-java/src/PaymentSigner.java", "ecb"),
        ("payments-java/src/PaymentSigner.java", "md5"),
        ("payments-java/src/PaymentSigner.java", "ecdh"),
        ("portal-node/auth.js", "rsa"),
        ("portal-node/auth.js", "rsa-sig"),
        ("portal-node/auth.js", "sha1"),
        ("portal-node/auth.js", "ecdh"),
        ("claims-dotnet/ClaimsCrypto.cs", "rsa"),
        ("claims-dotnet/ClaimsCrypto.cs", "md5"),
        ("claims-dotnet/ClaimsCrypto.cs", "ecdsa"),
        ("claims-dotnet/ClaimsCrypto.cs", "tls1.0"),
        ("claims-dotnet/ClaimsCrypto.cs", "aes-128"),
        ("ml-python/secure_store.py", "rsa"),
        ("ml-python/secure_store.py", "md5"),
        ("ml-python/secure_store.py", "3des"),
        ("ml-python/secure_store.py", "ecb"),
        ("gateway-go/tls.go", "x25519mlkem768"),
        ("gateway-go/tls.go", "ml-kem"),
        ("infra/nginx/nginx.conf", "tls1.0"),
        ("infra/nginx/nginx.conf", "tls1.1"),
        ("infra/nginx/nginx.conf", "rc4"),
        ("infra/nginx/nginx.conf", "3des"),
        ("infra/ssh/sshd_config", "dh"),
        ("infra/ssh/sshd_config", "rsa-sig"),
        ("legacy-c/crypto.c", "rc4"),
        ("legacy-c/crypto.c", "sha1"),
    }
    missing = planted - got
    assert not missing, missing
    assert info["files_scanned"] >= 9
