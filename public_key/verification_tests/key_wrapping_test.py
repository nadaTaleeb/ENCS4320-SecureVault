import os
import sys
import time

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from key_wrapping import wrap_content_key, unwrap_content_key, WrapError

from ed25519 import generate_keypair as ed_pubkey_from_seed

from echd import generate_keypair as x_keygen


def make_ed25519_keypair():
    seed = os.urandom(32)
    pub = ed_pubkey_from_seed(seed)
    return seed, pub


def make_x25519_keypair():
    return x_keygen()


# Tests

def test_roundtrip():
    content_key = os.urandom(32)
    layla_seed, layla_pub = make_ed25519_keypair()
    omar_priv, omar_pub = make_x25519_keypair()

    wrap = wrap_content_key(
        content_key,
        layla_seed,
        "layla",
        "omar",
        omar_pub,
        "thesis-draft.pdf",
        int(time.time()),
    )
    got = unwrap_content_key(
        wrap,
        omar_priv,
        layla_pub,
        "omar",
        int(time.time()),
    )
    assert got == content_key
    print("PASS: roundtrip")


def test_reject_wrong_recipient():
    content_key = os.urandom(32)
    layla_seed, layla_pub = make_ed25519_keypair()
    omar_priv, omar_pub = make_x25519_keypair()

    wrap = wrap_content_key(
        content_key, layla_seed, "layla", "omar", omar_pub,
        "doc", int(time.time()),
    )
    try:
        unwrap_content_key(wrap, omar_priv, layla_pub, "eve", int(time.time()))
        assert False, "should have rejected wrong recipient"
    except WrapError as e:
        assert "recipient" in str(e)
    print("PASS: rejects wrong recipient")


def test_reject_stale():
    content_key = os.urandom(32)
    layla_seed, layla_pub = make_ed25519_keypair()
    omar_priv, omar_pub = make_x25519_keypair()

    wrap = wrap_content_key(
        content_key, layla_seed, "layla", "omar", omar_pub,
        "doc", int(time.time()) - 3600,
    )
    try:
        unwrap_content_key(wrap, omar_priv, layla_pub, "omar", int(time.time()))
        assert False, "should have rejected stale wrap"
    except WrapError as e:
        assert "stale" in str(e)
    print("PASS: rejects stale wrap")


def test_reject_tampered_ciphertext():
    content_key = os.urandom(32)
    layla_seed, layla_pub = make_ed25519_keypair()
    omar_priv, omar_pub = make_x25519_keypair()

    wrap = wrap_content_key(
        content_key, layla_seed, "layla", "omar", omar_pub,
        "doc", int(time.time()),
    )
    ct = bytearray(bytes.fromhex(wrap["ct"]))
    ct[0] ^= 1
    wrap["ct"] = ct.hex()

    try:
        unwrap_content_key(wrap, omar_priv, layla_pub, "omar", int(time.time()))
        assert False, "should have rejected tampered ciphertext"
    except WrapError:
        pass
    print("PASS: rejects tampered ciphertext")


def test_reject_tampered_tag():
    content_key = os.urandom(32)
    layla_seed, layla_pub = make_ed25519_keypair()
    omar_priv, omar_pub = make_x25519_keypair()

    wrap = wrap_content_key(
        content_key, layla_seed, "layla", "omar", omar_pub,
        "doc", int(time.time()),
    )
    tag = bytearray(bytes.fromhex(wrap["tag"]))
    tag[0] ^= 1
    wrap["tag"] = tag.hex()

    try:
        unwrap_content_key(wrap, omar_priv, layla_pub, "omar", int(time.time()))
        assert False, "should have rejected tampered tag"
    except WrapError:
        pass
    print("PASS: rejects tampered tag")


def test_reject_tampered_metadata():
    content_key = os.urandom(32)
    layla_seed, layla_pub = make_ed25519_keypair()
    omar_priv, omar_pub = make_x25519_keypair()

    wrap = wrap_content_key(
        content_key, layla_seed, "layla", "omar", omar_pub,
        "doc", int(time.time()),
    )
    wrap["document"] = "other.pdf"

    try:
        unwrap_content_key(wrap, omar_priv, layla_pub, "omar", int(time.time()))
        assert False, "should have rejected tampered metadata"
    except WrapError as e:
        assert "signature" in str(e)
    print("PASS: rejects tampered metadata")


def test_reject_substituted_ephemeral_key():
    content_key = os.urandom(32)
    layla_seed, layla_pub = make_ed25519_keypair()
    omar_priv, omar_pub = make_x25519_keypair()

    wrap = wrap_content_key(
        content_key, layla_seed, "layla", "omar", omar_pub,
        "doc", int(time.time()),
    )
    wrap["eph_pub"] = os.urandom(32).hex()

    try:
        unwrap_content_key(wrap, omar_priv, layla_pub, "omar", int(time.time()))
        assert False, "should have rejected substituted ephemeral key"
    except WrapError as e:
        assert "signature" in str(e)
    print("PASS: rejects substituted ephemeral key")


def test_reject_wrong_sender_key():
    content_key = os.urandom(32)
    layla_seed, layla_pub = make_ed25519_keypair()
    eve_seed, eve_pub = make_ed25519_keypair()
    omar_priv, omar_pub = make_x25519_keypair()

    wrap = wrap_content_key(
        content_key, layla_seed, "layla", "omar", omar_pub,
        "doc", int(time.time()),
    )
    try:
        unwrap_content_key(wrap, omar_priv, eve_pub, "omar", int(time.time()))
        assert False, "should have rejected wrong sender key"
    except WrapError as e:
        assert "signature" in str(e)
    print("PASS: rejects wrong sender key")


def test_reject_missing_field():
    content_key = os.urandom(32)
    layla_seed, layla_pub = make_ed25519_keypair()
    omar_priv, omar_pub = make_x25519_keypair()

    wrap = wrap_content_key(
        content_key, layla_seed, "layla", "omar", omar_pub,
        "doc", int(time.time()),
    )
    del wrap["ct"]

    try:
        unwrap_content_key(wrap, omar_priv, layla_pub, "omar", int(time.time()))
        assert False, "should have rejected missing field"
    except WrapError as e:
        assert "missing field" in str(e)
    print("PASS: rejects missing field")


if __name__ == "__main__":
    test_roundtrip()
    test_reject_wrong_recipient()
    test_reject_stale()
    test_reject_tampered_ciphertext()
    test_reject_tampered_tag()
    test_reject_tampered_metadata()
    test_reject_substituted_ephemeral_key()
    test_reject_wrong_sender_key()
    test_reject_missing_field()
    print("\nALL KEY WRAP TESTS PASSED")