# High-level document encryption helpers built on AES-128-GCM.

import secrets
from src.document_security.GCM import (
    gcm_decrypt,
    gcm_encrypt,
    generate_nonce,
)
from src.document_security.constants import (
    AES_128_GCM_ALGORITHM_ID,
    AES_KEY_BYTES,
    DOCUMENT_ID_BYTES,
    GCM_NONCE_BYTES,
    PROTECTED_DOCUMENT_OBJECT_TYPE,
    PROTOCOL_VERSION,
    REVISION_ID_BYTES,
)

def generate_document_key() -> bytes:
    # Generate a fresh random 16-byte Document Master Key.
    return secrets.token_bytes(AES_KEY_BYTES)
def build_document_aad(
    document_id: bytes,
    document_version: int,
    revision_id: bytes,
    owner: str,
    nonce: bytes,
    ciphertext_length: int,
) -> bytes:
    # Serialize document metadata into one deterministic AAD byte sequence.

    if len(document_id) != DOCUMENT_ID_BYTES:
        raise ValueError(
            "Document ID must contain exactly 16 bytes"
        )

    if len(revision_id) != REVISION_ID_BYTES:
        raise ValueError(
            "Revision ID must contain exactly 16 bytes"
        )

    if len(nonce) != GCM_NONCE_BYTES:
        raise ValueError(
            "Document nonce must contain exactly 12 bytes"
        )

    maximum_uint64 = (1 << 64) - 1

    if document_version < 0:
        raise ValueError(
            "Document version must be an unsigned 64-bit integer"
        )

    if document_version > maximum_uint64:
        raise ValueError(
            "Document version must be an unsigned 64-bit integer"
        )

    if ciphertext_length < 0:
        raise ValueError(
            "Ciphertext length must be an unsigned 64-bit integer"
        )

    if ciphertext_length > maximum_uint64:
        raise ValueError(
            "Ciphertext length must be an unsigned 64-bit integer"
        )

    if not isinstance(owner, str):
        raise ValueError(
            "Owner identity must be a string"
        )

    owner_bytes = owner.encode("utf-8")

    if len(owner_bytes) == 0:
        raise ValueError(
            "Owner identity must not be empty"
        )

    maximum_owner_length = (1 << 16) - 1

    if len(owner_bytes) > maximum_owner_length:
        raise ValueError(
            "Owner identity is too long"
        )

    aad = bytearray()

    aad.extend(
        PROTOCOL_VERSION.to_bytes(
            1,
            byteorder="big",
        )
    )

    aad.extend(
        PROTECTED_DOCUMENT_OBJECT_TYPE.to_bytes(
            1,
            byteorder="big",
        )
    )

    aad.extend(
        AES_128_GCM_ALGORITHM_ID.to_bytes(
            1,
            byteorder="big",
        )
    )

    aad.extend(document_id)

    aad.extend(
        document_version.to_bytes(
            8,
            byteorder="big",
        )
    )

    aad.extend(revision_id)

    aad.extend(
        len(owner_bytes).to_bytes(
            2,
            byteorder="big",
        )
    )

    aad.extend(owner_bytes)
    aad.extend(nonce)

    aad.extend(
        ciphertext_length.to_bytes(
            8,
            byteorder="big",
        )
    )

    return bytes(aad)
def encrypt_document(
    document_key: bytes,
    plaintext: bytes,
    document_id: bytes,
    document_version: int,
    revision_id: bytes,
    owner: str,
) -> tuple[bytes, bytes, bytes]:
    # Encrypt a document and authenticate its canonical metadata.

    if not isinstance(plaintext, bytes):
        raise ValueError(
            "Document plaintext must be bytes"
        )

    nonce = generate_nonce()

    aad = build_document_aad(
        document_id=document_id,
        document_version=document_version,
        revision_id=revision_id,
        owner=owner,
        nonce=nonce,
        ciphertext_length=len(plaintext),
    )

    ciphertext, authentication_tag = gcm_encrypt(
        key=document_key,
        nonce=nonce,
        plaintext=plaintext,
        aad=aad,
    )

    return (
        nonce,
        ciphertext,
        authentication_tag,
    )

def decrypt_document(
    document_key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    authentication_tag: bytes,
    document_id: bytes,
    document_version: int,
    revision_id: bytes,
    owner: str,
) -> bytes:
    # Verify the document metadata and ciphertext before releasing plaintext.

    if not isinstance(ciphertext, bytes):
        raise ValueError(
            "Document ciphertext must be bytes"
        )

    aad = build_document_aad(
        document_id=document_id,
        document_version=document_version,
        revision_id=revision_id,
        owner=owner,
        nonce=nonce,
        ciphertext_length=len(ciphertext),
    )

    plaintext = gcm_decrypt(
        key=document_key,
        nonce=nonce,
        ciphertext=ciphertext,
        authentication_tag=authentication_tag,
        aad=aad,
    )

    return plaintext