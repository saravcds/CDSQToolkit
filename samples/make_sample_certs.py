"""Generate sample certificates and keys for testing the certificate scanner.

Usage: python samples/make_sample_certs.py <output_dir>
"""
import datetime as dt
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

out = sys.argv[1] if len(sys.argv) > 1 else "samples/demo-bank/certs"
os.makedirs(out, exist_ok=True)
now = dt.datetime.now(dt.timezone.utc)


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Demo Bank")])


def make_cert(cn, key, issuer_name, issuer_key, days, alg, ca=False):
    b = (x509.CertificateBuilder()
         .subject_name(name(cn)).issuer_name(issuer_name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(days=1))
         .not_valid_after(now + dt.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    return b.sign(issuer_key, alg)


def write(fn, data):
    with open(os.path.join(out, fn), "wb") as fh:
        fh.write(data)


pem = serialization.Encoding.PEM

# Root CA: RSA-4096, valid 15 years (long-lived signature risk)
ca_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
ca = make_cert("Demo Bank Root CA", ca_key, name("Demo Bank Root CA"), ca_key, 365 * 15, hashes.SHA256(), ca=True)
write("root-ca.crt", ca.public_bytes(pem))

# Legacy internal server: RSA-1024, SHA-1, self-signed
# (the cryptography library refuses SHA-1 signing, so use the openssl CLI)
import subprocess
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:1024", "-sha1", "-nodes", "-days", str(365 * 5),
                "-subj", "/CN=legacy-core.demobank.local/O=Demo Bank",
                "-keyout", os.path.join(out, "legacy-core.key"), "-out", os.path.join(out, "legacy-core.crt")],
               check=True, capture_output=True)

# Portal: EC P-256 issued by root, DER encoded
ec_key = ec.generate_private_key(ec.SECP256R1())
portal = make_cert("portal.demobank.example", ec_key, ca.subject, ca_key, 398, hashes.SHA256())
write("portal.der", portal.public_bytes(serialization.Encoding.DER))

# Encrypted private key (should not be opened)
write("payments.key", ec_key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                           serialization.BestAvailableEncryption(b"s3cret")))

# Unprotected PKCS#12 with an RSA-2048 key
p12_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
p12_cert = make_cert("api-client", p12_key, ca.subject, ca_key, 730, hashes.SHA256())
write("api-client.p12", pkcs12.serialize_key_and_certificates(b"api-client", p12_key, p12_cert, None,
                                                               serialization.NoEncryption()))

# SSH keys
ed = ed25519.Ed25519PrivateKey.generate()
rsa_ssh = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ak = (rsa_ssh.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
      + b" ops@demobank\n"
      + ed.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
      + b" deploy@demobank\n")
write("authorized_keys", ak)

# Post-quantum: ML-DSA-65 self-signed certificate, if this cryptography build supports it
try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    pq_key = mldsa.MLDSA65PrivateKey.generate()
    pq = make_cert("pq-pilot.demobank.example", pq_key, name("pq-pilot.demobank.example"), pq_key, 365, None)
    write("pq-pilot.crt", pq.public_bytes(pem))
    print("ML-DSA certificate created")
except Exception as exc:  # noqa: BLE001
    print(f"ML-DSA certificate not created: {type(exc).__name__}: {exc}")

print("Sample certificates written to", out)
