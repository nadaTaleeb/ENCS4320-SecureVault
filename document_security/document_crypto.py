#High-level document encryption helpers built on AES-128-GCM.

import secrets

from document_security.GCM import (
    gcm_decrypt,
    gcm_encrypt,
    generate_nonce,
)
from document_security.constants import (
    AES_128_GCM_ALGORITHM_ID,
    AES_KEY_BYTES,
    DOCUMENT_ID_BYTES,
    DOCUMENT_TIMESTAMP_BYTES,
    GCM_NONCE_BYTES,
    GCM_TAG_BYTES,
    PROTECTED_DOCUMENT_OBJECT_TYPE,
    PROTOCOL_VERSION,
    REVISION_ID_BYTES,
)

from anti_replay_and_document_freshness.document_freshness import (
    check_document_freshness,
    commit_document_freshness,
)

def generate_document_key() -> bytes:
    # Generate a fresh random 16-byte Document Master Key.
    return secrets.token_bytes(AES_KEY_BYTES)


def build_document_aad(
    document_id: bytes,
    document_version: int,
    revision_id: bytes,
    document_timestamp: int,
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

    if type(document_timestamp) is not int:
        raise ValueError(
            "Document timestamp must be an unsigned 64-bit integer"
        )

    if document_timestamp < 0:
        raise ValueError(
            "Document timestamp must be an unsigned 64-bit integer"
        )

    if document_timestamp > maximum_uint64:
        raise ValueError(
            "Document timestamp must be an unsigned 64-bit integer"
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
        document_timestamp.to_bytes(
            DOCUMENT_TIMESTAMP_BYTES,
            byteorder="big",
        )
    )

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
    document_timestamp: int,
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
        document_timestamp=document_timestamp,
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
    document_timestamp: int,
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
        document_timestamp=document_timestamp,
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


def serialize_protected_document(
    document_id: bytes,
    document_version: int,
    revision_id: bytes,
    document_timestamp: int,
    owner: str,
    nonce: bytes,
    ciphertext: bytes,
    authentication_tag: bytes,
) -> bytes:
    # Combine authenticated metadata, ciphertext, and tag into one stored object.

    if not isinstance(ciphertext, bytes):
        raise ValueError(
            "Document ciphertext must be bytes"
        )

    if not isinstance(authentication_tag, bytes):
        raise ValueError(
            "Authentication tag must be bytes"
        )

    if len(authentication_tag) != GCM_TAG_BYTES:
        raise ValueError(
            "Authentication tag must contain exactly 16 bytes"
        )

    aad = build_document_aad(
        document_id=document_id,
        document_version=document_version,
        revision_id=revision_id,
        document_timestamp=document_timestamp,
        owner=owner,
        nonce=nonce,
        ciphertext_length=len(ciphertext),
    )

    protected_document = bytearray()
    protected_document.extend(aad)
    protected_document.extend(ciphertext)
    protected_document.extend(authentication_tag)

    return bytes(protected_document)


def parse_protected_document(
    protected_document: bytes,
) -> dict[str, object]:
    # Separate a stored protected document into its individual fields.

    if not isinstance(protected_document, bytes):
        raise ValueError(
            "Protected document must be bytes"
        )

    minimum_length = (
        3
        + DOCUMENT_ID_BYTES
        + 8
        + REVISION_ID_BYTES
        + DOCUMENT_TIMESTAMP_BYTES
        + 2
        + GCM_NONCE_BYTES
        + 8
        + GCM_TAG_BYTES
    )

    if len(protected_document) < minimum_length:
        raise ValueError(
            "Protected document is too short"
        )

    position = 0

    protocol_version = protected_document[position]
    position = position + 1

    object_type = protected_document[position]
    position = position + 1

    algorithm_id = protected_document[position]
    position = position + 1

    if protocol_version != PROTOCOL_VERSION:
        raise ValueError(
            "Unsupported protocol version"
        )

    if object_type != PROTECTED_DOCUMENT_OBJECT_TYPE:
        raise ValueError(
            "Invalid protected document object type"
        )

    if algorithm_id != AES_128_GCM_ALGORITHM_ID:
        raise ValueError(
            "Unsupported encryption algorithm"
        )

    document_id_end = position + DOCUMENT_ID_BYTES
    document_id = protected_document[
        position:document_id_end
    ]
    position = document_id_end

    document_version_end = position + 8
    document_version = int.from_bytes(
        protected_document[
            position:document_version_end
        ],
        byteorder="big",
    )
    position = document_version_end

    revision_id_end = position + REVISION_ID_BYTES
    revision_id = protected_document[
        position:revision_id_end
    ]
    position = revision_id_end

    document_timestamp_end = (
        position + DOCUMENT_TIMESTAMP_BYTES
    )
    document_timestamp = int.from_bytes(
        protected_document[
            position:document_timestamp_end
        ],
        byteorder="big",
    )
    position = document_timestamp_end

    owner_length_end = position + 2
    owner_length = int.from_bytes(
        protected_document[
            position:owner_length_end
        ],
        byteorder="big",
    )
    position = owner_length_end

    if owner_length == 0:
        raise ValueError(
            "Document owner must not be empty"
        )

    required_bytes_after_owner = (
        owner_length
        + GCM_NONCE_BYTES
        + 8
        + GCM_TAG_BYTES
    )

    if (
        len(protected_document)
        < position + required_bytes_after_owner
    ):
        raise ValueError(
            "Protected document is incomplete"
        )

    owner_end = position + owner_length
    owner_bytes = protected_document[
        position:owner_end
    ]
    position = owner_end

    try:
        owner = owner_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(
            "Document owner is not valid UTF-8"
        ) from error

    nonce_end = position + GCM_NONCE_BYTES
    nonce = protected_document[
        position:nonce_end
    ]
    position = nonce_end

    ciphertext_length_end = position + 8
    ciphertext_length = int.from_bytes(
        protected_document[
            position:ciphertext_length_end
        ],
        byteorder="big",
    )
    position = ciphertext_length_end

    expected_length = (
        position
        + ciphertext_length
        + GCM_TAG_BYTES
    )

    if len(protected_document) != expected_length:
        raise ValueError(
            "Protected document length is invalid"
        )

    ciphertext_end = position + ciphertext_length
    ciphertext = protected_document[
        position:ciphertext_end
    ]
    position = ciphertext_end

    authentication_tag = protected_document[
        position:position + GCM_TAG_BYTES
    ]

    return {
        "document_id": document_id,
        "document_version": document_version,
        "revision_id": revision_id,
        "document_timestamp": document_timestamp,
        "owner": owner,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "authentication_tag": authentication_tag,
    }


def protect_document(
    document_key: bytes,
    plaintext: bytes,
    document_id: bytes,
    document_version: int,
    revision_id: bytes,
    document_timestamp: int,
    owner: str,
) -> bytes:
    # Encrypt and serialize a document into one protected binary object.

    nonce, ciphertext, authentication_tag = encrypt_document(
        document_key=document_key,
        plaintext=plaintext,
        document_id=document_id,
        document_version=document_version,
        revision_id=revision_id,
        document_timestamp=document_timestamp,
        owner=owner,
    )

    protected_document = serialize_protected_document(
        document_id=document_id,
        document_version=document_version,
        revision_id=revision_id,
        document_timestamp=document_timestamp,
        owner=owner,
        nonce=nonce,
        ciphertext=ciphertext,
        authentication_tag=authentication_tag,
    )

    return protected_document


def open_protected_document(
    document_key: bytes,
    protected_document: bytes,
) -> dict[str, object]:
    # Parse, authenticate, and decrypt one protected document object.

    parsed_document = parse_protected_document(
        protected_document
    )

    plaintext = decrypt_document(
        document_key=document_key,
        nonce=parsed_document["nonce"],
        ciphertext=parsed_document["ciphertext"],
        authentication_tag=parsed_document[
            "authentication_tag"
        ],
        document_id=parsed_document["document_id"],
        document_version=parsed_document[
            "document_version"
        ],
        revision_id=parsed_document["revision_id"],
        document_timestamp=parsed_document[
            "document_timestamp"
        ],
        owner=parsed_document["owner"],
    )

    return {
        "document_id": parsed_document["document_id"],
        "document_version": parsed_document[
            "document_version"
        ],
        "revision_id": parsed_document["revision_id"],
        "document_timestamp": parsed_document[
            "document_timestamp"
        ],
        "owner": parsed_document["owner"],
        "plaintext": plaintext,
    }

def accept_protected_document(
    document_key: bytes,
    protected_document: bytes,
) -> dict[str, object]:
    # Accept only a fresh, authentic document revision.

    parsed_document = parse_protected_document(
        protected_document
    )

    is_fresh = check_document_freshness(
        document_id=parsed_document["document_id"],
        document_version=parsed_document[
            "document_version"
        ],
        revision_id=parsed_document["revision_id"],
        document_timestamp=parsed_document[
            "document_timestamp"
        ],
    )

    if not is_fresh:
        raise ValueError(
            "Document revision is stale or has already been accepted"
        )

    opened_document = open_protected_document(
        document_key=document_key,
        protected_document=protected_document,
    )

    was_committed = commit_document_freshness(
        document_id=parsed_document["document_id"],
        document_version=parsed_document[
            "document_version"
        ],
        revision_id=parsed_document["revision_id"],
        document_timestamp=parsed_document[
            "document_timestamp"
        ],
    )

    if not was_committed:
        raise ValueError(
            "Document freshness state could not be committed"
        )

    return opened_document