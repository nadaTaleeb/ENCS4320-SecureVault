import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from ed25519 import generate_keypair, sign,verify

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization


def ref_pubkey(seed):
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def ref_sign(seed, msg):
    return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)


def test_keygen():
    for i in range(20):
        seed = os.urandom(32)
        ours = generate_keypair(seed)
        theirs = ref_pubkey(seed)
        assert ours == theirs, (
            f"\nseed:   {hex(seed)}"
            f"\nours:   {hex(ours)}"
            f"\ntheirs: {hex(theirs)}"
        )
    print("PASS: keygen (20 seeds)")


def test_sign():
    for i in range(20):
        seed = os.urandom(32)
        msg = os.urandom(50)
        ours = sign(seed, msg)
        theirs = ref_sign(seed, msg)
        assert ours == theirs, (
            f"\nseed:   {seed.hex()}"
            f"\nmsg:    {msg.hex()}"
            f"\nours:   {ours.hex()}"
            f"\ntheirs: {theirs.hex()}"
        )
    print("PASS: sign (20 messages)")

def test_verify():
    for i in range(20):
        seed = os.urandom(32)
        msg = os.urandom(50)
        pk = ref_pubkey(seed)
        sig = ref_sign(seed, msg)

        assert verify(pk, msg, sig), (
            f"\npk:  {hex(pk)}"
            f"\nmsg: {hex(msg)}"
            f"\nsig: {hex(sig)}"
        )

        # Tamper and expect rejection
        bad = bytearray(sig)
        bad[0] ^= 1
        assert not verify(pk, msg, bytes(bad)), "accepted tampered sig"

    print("PASS: verify (20 signatures)")


if __name__ == "__main__":
    test_keygen()
    test_sign()
    test_verify()
    print("\nALL ED25519 TESTS PASSED")