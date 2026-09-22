import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from credentials.hmac_sha256 import hmac_sha256   

HASH_LEN = 32   


def hkdf_extract(salt, ikm):

    if salt is None:
        salt = b"\x00" * HASH_LEN
    if isinstance(salt, str):
        salt = salt.encode("utf-8")
    if isinstance(ikm, str):
        ikm = ikm.encode("utf-8")
    return hmac_sha256(salt, ikm)


def hkdf_expand(prk, info, length):

    if length > 255 * HASH_LEN:
        raise ValueError("HKDF: requested length too large")
    if isinstance(info, str):
        info = info.encode("utf-8")

    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac_sha256(prk, t + info + bytes([counter]))
        okm += t
        counter += 1
    return okm[:length]


def hkdf(ikm, length, salt=None, info=b""):
    prk = hkdf_extract(salt, ikm)
    return hkdf_expand(prk, info, length)