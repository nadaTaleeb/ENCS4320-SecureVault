# Tests for the high-level document encryption helpers.

import pytest

from document_security.document_crypto import (
    build_document_aad,
    decrypt_document,
    encrypt_document,
    generate_document_key,
    open_protected_document,
    parse_protected_document,
    protect_document,
    serialize_protected_document,
)

from document_security.constants import AES_KEY_BYTES


def test_generate_document_key_returns_correct_size():
    document_key = generate_document_key()

    assert isinstance(document_key, bytes)
    assert len(document_key) == AES_KEY_BYTES


def test_generate_document_key_returns_fresh_keys():
    first_key = generate_document_key()
    second_key = generate_document_key()

    assert first_key != second_key


def test_build_document_aad_returns_expected_layout():
    document_id = bytes(range(16))
    revision_id = bytes(range(16, 32))
    nonce = bytes(range(32, 44))

    aad = build_document_aad(
        document_id=document_id,
        document_version=5,
        revision_id=revision_id,
        owner="nora",
        nonce=nonce,
        ciphertext_length=100,
    )

    expected = bytearray()

    expected.extend((1).to_bytes(1, byteorder="big"))
    expected.extend((1).to_bytes(1, byteorder="big"))
    expected.extend((1).to_bytes(1, byteorder="big"))
    expected.extend(document_id)
    expected.extend((5).to_bytes(8, byteorder="big"))
    expected.extend(revision_id)
    expected.extend((4).to_bytes(2, byteorder="big"))
    expected.extend(b"nora")
    expected.extend(nonce)
    expected.extend((100).to_bytes(8, byteorder="big"))

    assert aad == bytes(expected)


def test_build_document_aad_is_deterministic():
    document_id = bytes(16)
    revision_id = bytes([1] * 16)
    nonce = bytes([2] * 12)

    first_aad = build_document_aad(
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        owner="nora",
        nonce=nonce,
        ciphertext_length=50,
    )

    second_aad = build_document_aad(
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        owner="nora",
        nonce=nonce,
        ciphertext_length=50,
    )

    assert first_aad == second_aad


def test_build_document_aad_changes_when_owner_changes():
    document_id = bytes(16)
    revision_id = bytes([1] * 16)
    nonce = bytes([2] * 12)

    nora_aad = build_document_aad(
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        owner="nora",
        nonce=nonce,
        ciphertext_length=50,
    )

    alice_aad = build_document_aad(
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        owner="alice",
        nonce=nonce,
        ciphertext_length=50,
    )

    assert nora_aad != alice_aad


def test_build_document_aad_rejects_wrong_document_id_length():
    with pytest.raises(ValueError):
        build_document_aad(
            document_id=bytes(15),
            document_version=1,
            revision_id=bytes(16),
            owner="nora",
            nonce=bytes(12),
            ciphertext_length=50,
        )


def test_build_document_aad_rejects_wrong_nonce_length():
    with pytest.raises(ValueError):
        build_document_aad(
            document_id=bytes(16),
            document_version=1,
            revision_id=bytes(16),
            owner="nora",
            nonce=bytes(11),
            ciphertext_length=50,
        )


def test_build_document_aad_rejects_negative_version():
    with pytest.raises(ValueError):
        build_document_aad(
            document_id=bytes(16),
            document_version=-1,
            revision_id=bytes(16),
            owner="nora",
            nonce=bytes(12),
            ciphertext_length=50,
        )


def test_build_document_aad_rejects_empty_owner():
    with pytest.raises(ValueError):
        build_document_aad(
            document_id=bytes(16),
            document_version=1,
            revision_id=bytes(16),
            owner="",
            nonce=bytes(12),
            ciphertext_length=50,
        )


def test_encrypt_document_returns_protected_values():
    document_key = bytes(range(16))
    plaintext = b"This is Nora's protected document."

    nonce, ciphertext, authentication_tag = encrypt_document(
        document_key=document_key,
        plaintext=plaintext,
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        owner="nora",
    )

    assert isinstance(nonce, bytes)
    assert len(nonce) == 12

    assert isinstance(ciphertext, bytes)
    assert len(ciphertext) == len(plaintext)
    assert ciphertext != plaintext

    assert isinstance(authentication_tag, bytes)
    assert len(authentication_tag) == 16


def test_document_encryption_round_trip():
    document_key = bytes(range(16))
    plaintext = b"This is Nora's protected document."

    document_id = bytes(16)
    revision_id = bytes([1] * 16)

    nonce, ciphertext, authentication_tag = encrypt_document(
        document_key=document_key,
        plaintext=plaintext,
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        owner="nora",
    )

    recovered_plaintext = decrypt_document(
        document_key=document_key,
        nonce=nonce,
        ciphertext=ciphertext,
        authentication_tag=authentication_tag,
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        owner="nora",
    )

    assert recovered_plaintext == plaintext


def test_decrypt_document_rejects_modified_ciphertext():
    document_key = bytes(range(16))
    plaintext = b"This is Nora's protected document."

    document_id = bytes(16)
    revision_id = bytes([1] * 16)

    nonce, ciphertext, authentication_tag = encrypt_document(
        document_key=document_key,
        plaintext=plaintext,
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        owner="nora",
    )

    modified_ciphertext = bytearray(ciphertext)
    modified_ciphertext[0] = modified_ciphertext[0] ^ 1

    with pytest.raises(ValueError):
        decrypt_document(
            document_key=document_key,
            nonce=nonce,
            ciphertext=bytes(modified_ciphertext),
            authentication_tag=authentication_tag,
            document_id=document_id,
            document_version=1,
            revision_id=revision_id,
            owner="nora",
        )


def test_decrypt_document_rejects_modified_owner():
    document_key = bytes(range(16))
    plaintext = b"This is Nora's protected document."

    document_id = bytes(16)
    revision_id = bytes([1] * 16)

    nonce, ciphertext, authentication_tag = encrypt_document(
        document_key=document_key,
        plaintext=plaintext,
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        owner="nora",
    )

    with pytest.raises(ValueError):
        decrypt_document(
            document_key=document_key,
            nonce=nonce,
            ciphertext=ciphertext,
            authentication_tag=authentication_tag,
            document_id=document_id,
            document_version=1,
            revision_id=revision_id,
            owner="alice",
        )


def test_decrypt_document_rejects_modified_authentication_tag():
    # Decryption must fail when the authentication tag is modified.
    document_key = generate_document_key()
    document_id = bytes(range(16))
    revision_id = bytes(range(16, 32))
    plaintext = b"Confidential document contents"

    nonce, ciphertext, authentication_tag = encrypt_document(
        document_key=document_key,
        plaintext=plaintext,
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        owner="nora",
    )

    modified_tag = bytearray(authentication_tag)
    modified_tag[0] = modified_tag[0] ^ 1
    modified_tag = bytes(modified_tag)

    with pytest.raises(ValueError):
        decrypt_document(
            document_key=document_key,
            nonce=nonce,
            ciphertext=ciphertext,
            authentication_tag=modified_tag,
            document_id=document_id,
            document_version=1,
            revision_id=revision_id,
            owner="nora",
        )


def test_serialize_protected_document_returns_expected_bytes():
    # The stored object must contain AAD, ciphertext, and authentication tag.
    document_id = bytes(16)
    revision_id = bytes([1] * 16)
    nonce = bytes([2] * 12)
    ciphertext = b"encrypted document"
    authentication_tag = bytes([3] * 16)

    protected_document = serialize_protected_document(
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        owner="nora",
        nonce=nonce,
        ciphertext=ciphertext,
        authentication_tag=authentication_tag,
    )

    aad = build_document_aad(
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        owner="nora",
        nonce=nonce,
        ciphertext_length=len(ciphertext),
    )

    expected = (
        aad
        + ciphertext
        + authentication_tag
    )

    assert protected_document == expected


def test_serialize_protected_document_rejects_wrong_tag_length():
    # A protected document must contain a complete 16-byte GCM tag.
    with pytest.raises(ValueError):
        serialize_protected_document(
            document_id=bytes(16),
            document_version=1,
            revision_id=bytes([1] * 16),
            owner="nora",
            nonce=bytes(12),
            ciphertext=b"encrypted document",
            authentication_tag=bytes(15),
        )


def test_parse_protected_document_returns_original_fields():
    # Parsing must recover every field stored by the serializer.
    document_id = bytes(range(16))
    revision_id = bytes(range(16, 32))
    nonce = bytes(range(32, 44))
    ciphertext = b"encrypted document"
    authentication_tag = bytes([3] * 16)

    protected_document = serialize_protected_document(
        document_id=document_id,
        document_version=5,
        revision_id=revision_id,
        owner="nora",
        nonce=nonce,
        ciphertext=ciphertext,
        authentication_tag=authentication_tag,
    )

    parsed = parse_protected_document(
        protected_document
    )

    assert parsed["document_id"] == document_id
    assert parsed["document_version"] == 5
    assert parsed["revision_id"] == revision_id
    assert parsed["owner"] == "nora"
    assert parsed["nonce"] == nonce
    assert parsed["ciphertext"] == ciphertext
    assert (
        parsed["authentication_tag"]
        == authentication_tag
    )


def test_parse_protected_document_rejects_short_input():
    # Parsing must reject an incomplete protected document.
    with pytest.raises(ValueError):
        parse_protected_document(bytes(20))


def test_parse_protected_document_rejects_wrong_protocol_version():
    # Parsing must reject unsupported protocol versions.
    protected_document = bytearray(
        serialize_protected_document(
            document_id=bytes(16),
            document_version=1,
            revision_id=bytes([1] * 16),
            owner="nora",
            nonce=bytes(12),
            ciphertext=b"encrypted document",
            authentication_tag=bytes(16),
        )
    )

    protected_document[0] = 99

    with pytest.raises(ValueError):
        parse_protected_document(
            bytes(protected_document)
        )

def test_protect_document_returns_complete_stored_object():
    # Protection must return one parseable encrypted document object.
    document_key = bytes(range(16))
    plaintext = b"This is Nora's protected document."
    document_id = bytes(range(16))
    revision_id = bytes(range(16, 32))

    protected_document = protect_document(
        document_key=document_key,
        plaintext=plaintext,
        document_id=document_id,
        document_version=5,
        revision_id=revision_id,
        owner="nora",
    )

    parsed = parse_protected_document(
        protected_document
    )

    assert isinstance(protected_document, bytes)
    assert parsed["document_id"] == document_id
    assert parsed["document_version"] == 5
    assert parsed["revision_id"] == revision_id
    assert parsed["owner"] == "nora"
    assert len(parsed["nonce"]) == 12
    assert parsed["ciphertext"] != plaintext
    assert len(parsed["ciphertext"]) == len(plaintext)
    assert len(parsed["authentication_tag"]) == 16



def test_open_protected_document_returns_verified_plaintext():
    # Opening must recover the plaintext and authenticated metadata.
    document_key = bytes(range(16))
    plaintext = b"This is Nora's protected document."
    document_id = bytes(range(16))
    revision_id = bytes(range(16, 32))

    protected_document = protect_document(
        document_key=document_key,
        plaintext=plaintext,
        document_id=document_id,
        document_version=5,
        revision_id=revision_id,
        owner="nora",
    )

    opened_document = open_protected_document(
        document_key=document_key,
        protected_document=protected_document,
    )

    assert opened_document["document_id"] == document_id
    assert opened_document["document_version"] == 5
    assert opened_document["revision_id"] == revision_id
    assert opened_document["owner"] == "nora"
    assert opened_document["plaintext"] == plaintext


def test_open_protected_document_rejects_modified_ciphertext():
    # Opening must fail when a ciphertext byte is modified.
    document_key = bytes(range(16))

    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Confidential document contents",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        owner="nora",
    )

    modified_document = bytearray(
        protected_document
    )

    ciphertext_byte_position = (
        len(modified_document)
        - 16
        - 1
    )

    modified_document[ciphertext_byte_position] = (
        modified_document[ciphertext_byte_position]
        ^ 1
    )

    with pytest.raises(ValueError):
        open_protected_document(
            document_key=document_key,
            protected_document=bytes(
                modified_document
            ),
        )


def test_open_protected_document_rejects_wrong_key():
    # Opening must fail when a different document key is supplied.
    correct_key = bytes(range(16))
    wrong_key = bytes(range(1, 17))

    protected_document = protect_document(
        document_key=correct_key,
        plaintext=b"Confidential document contents",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        owner="nora",
    )

    with pytest.raises(ValueError):
        open_protected_document(
            document_key=wrong_key,
            protected_document=protected_document,
        )

def test_open_protected_document_rejects_modified_document_id():
    # Opening must fail when the authenticated document ID is modified.
    document_key = bytes(range(16))

    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Confidential document contents",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        owner="nora",
    )

    modified_document = bytearray(
        protected_document
    )

    document_id_position = 3

    modified_document[document_id_position] = (
        modified_document[document_id_position]
        ^ 1
    )

    with pytest.raises(ValueError):
        open_protected_document(
            document_key=document_key,
            protected_document=bytes(
                modified_document
            ),
        )


def test_open_protected_document_rejects_modified_version():
    # Opening must fail when the authenticated document version is modified.
    document_key = bytes(range(16))

    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Confidential document contents",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        owner="nora",
    )

    modified_document = bytearray(
        protected_document
    )

    document_version_position = (
        3
        + 16
    )

    modified_document[document_version_position] = (
        modified_document[document_version_position]
        ^ 1
    )

    with pytest.raises(ValueError):
        open_protected_document(
            document_key=document_key,
            protected_document=bytes(
                modified_document
            ),
        )


def test_open_protected_document_rejects_modified_revision_id():
    # Opening must fail when the authenticated revision ID is modified.
    document_key = bytes(range(16))

    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Confidential document contents",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        owner="nora",
    )

    modified_document = bytearray(
        protected_document
    )

    revision_id_position = (
        3
        + 16
        + 8
    )

    modified_document[revision_id_position] = (
        modified_document[revision_id_position]
        ^ 1
    )

    with pytest.raises(ValueError):
        open_protected_document(
            document_key=document_key,
            protected_document=bytes(
                modified_document
            ),
        )


def test_open_protected_document_rejects_modified_nonce():
    # Opening must fail when the authenticated GCM nonce is modified.
    document_key = bytes(range(16))
    owner = "nora"

    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Confidential document contents",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        owner=owner,
    )

    modified_document = bytearray(
        protected_document
    )

    owner_bytes = owner.encode("utf-8")

    nonce_position = (
        3
        + 16
        + 8
        + 16
        + 2
        + len(owner_bytes)
    )

    modified_document[nonce_position] = (
        modified_document[nonce_position]
        ^ 1
    )

    with pytest.raises(ValueError):
        open_protected_document(
            document_key=document_key,
            protected_document=bytes(
                modified_document
            ),
        )


def test_protected_document_supports_empty_plaintext():
    # An empty document must still be authenticated and recoverable.
    document_key = bytes(range(16))

    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        owner="nora",
    )

    opened_document = open_protected_document(
        document_key=document_key,
        protected_document=protected_document,
    )

    assert opened_document["plaintext"] == b""


def test_protected_document_supports_arabic_owner():
    # UTF-8 owner names must survive protection and parsing.
    document_key = bytes(range(16))

    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Arabic owner test",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        owner="نورا",
    )

    opened_document = open_protected_document(
        document_key=document_key,
        protected_document=protected_document,
    )

    assert opened_document["owner"] == "نورا"
    assert (
        opened_document["plaintext"]
        == b"Arabic owner test"
    )


def test_parse_protected_document_rejects_extra_bytes():
    # Parsing must reject unrecognized bytes after the authentication tag.
    protected_document = serialize_protected_document(
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        owner="nora",
        nonce=bytes(12),
        ciphertext=b"encrypted document",
        authentication_tag=bytes(16),
    )

    protected_document_with_extra_byte = (
        protected_document
        + bytes([0])
    )

    with pytest.raises(ValueError):
        parse_protected_document(
            protected_document_with_extra_byte
        )


def test_parse_protected_document_rejects_wrong_object_type():
    # Parsing must reject objects that are not protected documents.
    protected_document = bytearray(
        serialize_protected_document(
            document_id=bytes(16),
            document_version=1,
            revision_id=bytes([1] * 16),
            owner="nora",
            nonce=bytes(12),
            ciphertext=b"encrypted document",
            authentication_tag=bytes(16),
        )
    )

    protected_document[1] = 99

    with pytest.raises(ValueError):
        parse_protected_document(
            bytes(protected_document)
        )


def test_parse_protected_document_rejects_wrong_algorithm():
    # Parsing must reject unsupported encryption algorithm identifiers.
    protected_document = bytearray(
        serialize_protected_document(
            document_id=bytes(16),
            document_version=1,
            revision_id=bytes([1] * 16),
            owner="nora",
            nonce=bytes(12),
            ciphertext=b"encrypted document",
            authentication_tag=bytes(16),
        )
    )

    protected_document[2] = 99

    with pytest.raises(ValueError):
        parse_protected_document(
            bytes(protected_document)
        )


def test_parse_protected_document_rejects_modified_ciphertext_length():
    # Parsing must reject a modified ciphertext-length field.
    owner = "nora"

    protected_document = bytearray(
        serialize_protected_document(
            document_id=bytes(16),
            document_version=1,
            revision_id=bytes([1] * 16),
            owner=owner,
            nonce=bytes(12),
            ciphertext=b"encrypted document",
            authentication_tag=bytes(16),
        )
    )

    owner_bytes = owner.encode("utf-8")

    ciphertext_length_position = (
        3
        + 16
        + 8
        + 16
        + 2
        + len(owner_bytes)
        + 12
    )

    final_length_byte_position = (
        ciphertext_length_position
        + 7
    )

    protected_document[
        final_length_byte_position
    ] = (
        protected_document[
            final_length_byte_position
        ]
        ^ 1
    )

    with pytest.raises(ValueError):
        parse_protected_document(
            bytes(protected_document)
        )