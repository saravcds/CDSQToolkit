import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def make_ec():
    return ec.generate_private_key(ec.SECP256R1())


def checksum(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def model_id(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def old_cipher(key, iv):
    return Cipher(algorithms.TripleDES(key), modes.ECB())
