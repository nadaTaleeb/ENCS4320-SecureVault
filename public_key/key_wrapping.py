import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import json
from public_key.echd import x25519, generate_keypair as x_keygen
from public_key.hkdf import hkdf
from public_key.ed25519 import sign, verify
from document_security.GCM import gcm_encrypt, gcm_decrypt


# Constants

WRAP_INFO = b"SecureVault-v1-wrap"
NONCE_LEN = 12
TAG_LEN = 16
WRAP_KEY_LEN = 16       # AES-128 key
CONTENT_KEY_LEN = 32
MAX_WRAP_AGE_SECONDS = 300



def _aad_for(sender_id, recipient_id, document_id, timestamp):

    return (
        sender_id.encode() + b"|" +
        recipient_id.encode() + b"|" +
        document_id.encode() + b"|" +
        str(timestamp).encode()
    )


def canonical_bytes(wrap):

    fields = {k: wrap[k] for k in sorted(wrap) if k != "signature"}
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()


class WrapError(Exception):
    pass


# Sender side

def wrap_content_key(
    content_key,
    sender_signing_seed,
    sender_id,
    recipient_id,
    recipient_public_key,
    document_id,
    timestamp,
):

    if len(content_key) != CONTENT_KEY_LEN:
        raise ValueError(f"content_key must be {CONTENT_KEY_LEN} bytes")

    # 1. Fresh ephemeral X25519 keypair
    eph_priv, eph_pub = x_keygen()

    # 2. Shared secret and wrap key
    raw = x25519(eph_priv, recipient_public_key)
    if raw == b"\x00" * 32:
        raise ValueError("X25519 produced all-zero output")
    wrap_key = hkdf(raw, WRAP_KEY_LEN, salt=None, info=WRAP_INFO)
    del(eph_priv)
    # 3. Encrypt the content key under the wrap key
    nonce = os.urandom(NONCE_LEN)
    aad = _aad_for(sender_id, recipient_id, document_id, timestamp)
    ct, tag = gcm_encrypt(wrap_key, nonce, content_key, aad)

    # 4. Build the wrap object (without signature yet)
    wrap = {
        "eph_pub":   eph_pub.hex(),
        "nonce":     nonce.hex(),
        "ct":        ct.hex(),
        "tag":       tag.hex(),
        "sender":    sender_id,
        "recipient": recipient_id,
        "document":  document_id,
        "timestamp": timestamp,
    }

    # 5. Sign the canonical bytes
    msg = canonical_bytes(wrap)
    signature = sign(sender_signing_seed, msg)
    wrap["signature"] = signature.hex()

    return wrap


# Recipient side

def unwrap_content_key(
    wrap,
    recipient_private_key,
    sender_public_key,
    recipient_id,
    now,
):

    # 1. Required fields
    for f in ("eph_pub", "nonce", "ct", "tag", "sender", "recipient",
              "document", "timestamp", "signature"):
        if f not in wrap:
            raise WrapError(f"missing field: {f}")

    # 2. Recipient check
    if wrap["recipient"] != recipient_id:
        raise WrapError("not addressed to this recipient")

    # 3. Freshness check
    age = now - wrap["timestamp"]
    if age < 0 or age > MAX_WRAP_AGE_SECONDS:
        raise WrapError(f"stale wrap (age {age}s)")

    # 4. Verify Ed25519 signature over the canonical bytes
    msg = canonical_bytes(wrap)
    try:
        sig = bytes.fromhex(wrap["signature"])
    except ValueError:
        raise WrapError("signature is not valid hex")
    if not verify(sender_public_key, msg, sig):
        raise WrapError("signature verification failed")

    # 5. Derive the wrap key
    try:
        eph_pub = bytes.fromhex(wrap["eph_pub"])
    except ValueError:
        raise WrapError("ephemeral key is not valid hex")
    if len(eph_pub) != 32:
        raise WrapError("ephemeral key has wrong length")

    raw = x25519(recipient_private_key, eph_pub)
    if raw == b"\x00" * 32:
        raise WrapError("X25519 produced all-zero output")
    wrap_key = hkdf(raw, WRAP_KEY_LEN, salt=None, info=WRAP_INFO)

    # 6. Decode nonce, ciphertext, tag
    try:
        nonce = bytes.fromhex(wrap["nonce"])
        ct    = bytes.fromhex(wrap["ct"])
        tag   = bytes.fromhex(wrap["tag"])
    except ValueError:
        raise WrapError("nonce/ct/tag is not valid hex")

    if len(nonce) != NONCE_LEN:
        raise WrapError("nonce has wrong length")
    if len(tag) != TAG_LEN:
        raise WrapError("tag has wrong length")

    aad = _aad_for(wrap["sender"], wrap["recipient"],
                   wrap["document"], wrap["timestamp"])

    # 7. Decrypt (raises on authentication failure)
    try:
        content_key = gcm_decrypt(wrap_key, nonce, ct, tag, aad)
    except Exception:
        raise WrapError("AES-GCM authentication failed")

    if len(content_key) != CONTENT_KEY_LEN:
        raise WrapError("decrypted content key has wrong length")

    return content_key