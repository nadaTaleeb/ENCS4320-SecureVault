# High-level document encryption helpers built on AES-128-GCM.

import secrets

from src.document_security.constants import AES_KEY_BYTES


def generate_document_key() -> bytes:
    # Generate a fresh random 16-byte Document Master Key.
    return secrets.token_bytes(AES_KEY_BYTES)