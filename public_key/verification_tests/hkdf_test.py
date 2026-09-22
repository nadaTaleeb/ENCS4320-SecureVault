import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import os
from hkdf import hkdf_extract, hkdf_expand, hkdf
from credentials.sha256 import sha256
from credentials.hmac_sha256 import hmac_sha256


def test_sha256():
    """FIPS 180-4 known vector: SHA-256('abc')."""
    assert sha256(b"abc").hex() == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )
    print("PASS: sha256('abc')")


def test_hmac_sha256():
    """RFC 4231 test case 1."""
    key = b"\x0b" * 20
    msg = b"Hi There"
    expected = bytes.fromhex(
        "b0344c61d8db38535ca8afceaf0bf12b"
        "881dc200c9833da726e9376c2e32cff7"
    )
    assert hmac_sha256(key, msg) == expected
    print("PASS: HMAC-SHA256 RFC 4231 case 1")


def test_hkdf_rfc5869_case1():
    """RFC 5869 §A.1 test case 1."""
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")

    expected_prk = bytes.fromhex(
        "077709362c2e32df0ddc3f0dc47bba63"
        "90b6c73bb50f9c3122ec844ad7c2b3e5"
    )
    expected_okm = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )

    prk = hkdf_extract(salt, ikm)
    assert prk == expected_prk, f"\ngot:  {prk.hex()}\nwant: {expected_prk.hex()}"

    okm = hkdf_expand(prk, info, 42)
    assert okm == expected_okm, f"\ngot:  {okm.hex()}\nwant: {expected_okm.hex()}"

    print("PASS: HKDF RFC 5869 case 1")


def test_hkdf_full():
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    expected = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )
    assert hkdf(ikm, 42, salt, info) == expected
    print("PASS: HKDF full (extract + expand)")


if __name__ == "__main__":
    test_sha256()
    test_hmac_sha256()
    test_hkdf_rfc5869_case1()
    test_hkdf_full()
    print("\nALL HKDF TESTS PASSED")