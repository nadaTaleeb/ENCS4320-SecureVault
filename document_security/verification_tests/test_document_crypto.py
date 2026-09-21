"""Tests for the high-level document encryption helpers."""

import pytest

from document_security.constants import AES_KEY_BYTES
from document_security.document_crypto import (
    accept_protected_document,
    build_document_aad,
    decrypt_document,
    encrypt_document,
    generate_document_key,
    open_protected_document,
    parse_protected_document,
    protect_document,
    serialize_protected_document,
)

import anti_replay_and_document_freshness.document_freshness as document_freshness

DOCUMENT_TIMESTAMP = 1_700_000_000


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
        document_timestamp=DOCUMENT_TIMESTAMP,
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
    expected.extend(
        DOCUMENT_TIMESTAMP.to_bytes(
            8,
            byteorder="big",
        )
    )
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
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
        nonce=nonce,
        ciphertext_length=50,
    )

    second_aad = build_document_aad(
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        document_timestamp=DOCUMENT_TIMESTAMP,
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
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
        nonce=nonce,
        ciphertext_length=50,
    )

    alice_aad = build_document_aad(
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        document_timestamp=DOCUMENT_TIMESTAMP,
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
            document_timestamp=DOCUMENT_TIMESTAMP,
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
            document_timestamp=DOCUMENT_TIMESTAMP,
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
            document_timestamp=DOCUMENT_TIMESTAMP,
            owner="nora",
            nonce=bytes(12),
            ciphertext_length=50,
        )


def test_build_document_aad_rejects_negative_timestamp():
    with pytest.raises(ValueError):
        build_document_aad(
            document_id=bytes(16),
            document_version=1,
            revision_id=bytes(16),
            document_timestamp=-1,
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
            document_timestamp=DOCUMENT_TIMESTAMP,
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
        document_timestamp=DOCUMENT_TIMESTAMP,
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
        document_timestamp=DOCUMENT_TIMESTAMP,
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
        document_timestamp=DOCUMENT_TIMESTAMP,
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
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    modified_ciphertext = bytearray(ciphertext)
    modified_ciphertext[0] ^= 1

    with pytest.raises(ValueError):
        decrypt_document(
            document_key=document_key,
            nonce=nonce,
            ciphertext=bytes(modified_ciphertext),
            authentication_tag=authentication_tag,
            document_id=document_id,
            document_version=1,
            revision_id=revision_id,
            document_timestamp=DOCUMENT_TIMESTAMP,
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
        document_timestamp=DOCUMENT_TIMESTAMP,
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
            document_timestamp=DOCUMENT_TIMESTAMP,
            owner="alice",
        )


def test_decrypt_document_rejects_modified_authentication_tag():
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
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    modified_tag = bytearray(authentication_tag)
    modified_tag[0] ^= 1

    with pytest.raises(ValueError):
        decrypt_document(
            document_key=document_key,
            nonce=nonce,
            ciphertext=ciphertext,
            authentication_tag=bytes(modified_tag),
            document_id=document_id,
            document_version=1,
            revision_id=revision_id,
            document_timestamp=DOCUMENT_TIMESTAMP,
            owner="nora",
        )


def test_serialize_protected_document_returns_expected_bytes():
    document_id = bytes(16)
    revision_id = bytes([1] * 16)
    nonce = bytes([2] * 12)
    ciphertext = b"encrypted document"
    authentication_tag = bytes([3] * 16)

    protected_document = serialize_protected_document(
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
        nonce=nonce,
        ciphertext=ciphertext,
        authentication_tag=authentication_tag,
    )

    aad = build_document_aad(
        document_id=document_id,
        document_version=1,
        revision_id=revision_id,
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
        nonce=nonce,
        ciphertext_length=len(ciphertext),
    )

    expected = aad + ciphertext + authentication_tag

    assert protected_document == expected


def test_serialize_protected_document_rejects_wrong_tag_length():
    with pytest.raises(ValueError):
        serialize_protected_document(
            document_id=bytes(16),
            document_version=1,
            revision_id=bytes([1] * 16),
            document_timestamp=DOCUMENT_TIMESTAMP,
            owner="nora",
            nonce=bytes(12),
            ciphertext=b"encrypted document",
            authentication_tag=bytes(15),
        )


def test_parse_protected_document_returns_original_fields():
    document_id = bytes(range(16))
    revision_id = bytes(range(16, 32))
    nonce = bytes(range(32, 44))
    ciphertext = b"encrypted document"
    authentication_tag = bytes([3] * 16)

    protected_document = serialize_protected_document(
        document_id=document_id,
        document_version=5,
        revision_id=revision_id,
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
        nonce=nonce,
        ciphertext=ciphertext,
        authentication_tag=authentication_tag,
    )

    parsed = parse_protected_document(protected_document)

    assert parsed["document_id"] == document_id
    assert parsed["document_version"] == 5
    assert parsed["revision_id"] == revision_id
    assert parsed["document_timestamp"] == DOCUMENT_TIMESTAMP
    assert parsed["owner"] == "nora"
    assert parsed["nonce"] == nonce
    assert parsed["ciphertext"] == ciphertext
    assert parsed["authentication_tag"] == authentication_tag


def test_parse_protected_document_rejects_short_input():
    with pytest.raises(ValueError):
        parse_protected_document(bytes(20))


def test_parse_protected_document_rejects_wrong_protocol_version():
    protected_document = bytearray(
        serialize_protected_document(
            document_id=bytes(16),
            document_version=1,
            revision_id=bytes([1] * 16),
            document_timestamp=DOCUMENT_TIMESTAMP,
            owner="nora",
            nonce=bytes(12),
            ciphertext=b"encrypted document",
            authentication_tag=bytes(16),
        )
    )
    protected_document[0] = 99

    with pytest.raises(ValueError):
        parse_protected_document(bytes(protected_document))


def test_protect_document_returns_complete_stored_object():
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
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    parsed = parse_protected_document(protected_document)

    assert isinstance(protected_document, bytes)
    assert parsed["document_id"] == document_id
    assert parsed["document_version"] == 5
    assert parsed["revision_id"] == revision_id
    assert parsed["document_timestamp"] == DOCUMENT_TIMESTAMP
    assert parsed["owner"] == "nora"
    assert len(parsed["nonce"]) == 12
    assert parsed["ciphertext"] != plaintext
    assert len(parsed["ciphertext"]) == len(plaintext)
    assert len(parsed["authentication_tag"]) == 16


def test_open_protected_document_returns_verified_plaintext():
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
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    opened_document = open_protected_document(
        document_key=document_key,
        protected_document=protected_document,
    )

    assert opened_document["document_id"] == document_id
    assert opened_document["document_version"] == 5
    assert opened_document["revision_id"] == revision_id
    assert opened_document["document_timestamp"] == DOCUMENT_TIMESTAMP
    assert opened_document["owner"] == "nora"
    assert opened_document["plaintext"] == plaintext


def test_open_protected_document_rejects_modified_ciphertext():
    document_key = bytes(range(16))
    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Confidential document contents",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    modified_document = bytearray(protected_document)
    ciphertext_byte_position = len(modified_document) - 16 - 1
    modified_document[ciphertext_byte_position] ^= 1

    with pytest.raises(ValueError):
        open_protected_document(
            document_key=document_key,
            protected_document=bytes(modified_document),
        )


def test_open_protected_document_rejects_wrong_key():
    correct_key = bytes(range(16))
    wrong_key = bytes(range(1, 17))
    protected_document = protect_document(
        document_key=correct_key,
        plaintext=b"Confidential document contents",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    with pytest.raises(ValueError):
        open_protected_document(
            document_key=wrong_key,
            protected_document=protected_document,
        )


def test_open_protected_document_rejects_modified_document_id():
    document_key = bytes(range(16))
    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Confidential document contents",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    modified_document = bytearray(protected_document)
    document_id_position = 3
    modified_document[document_id_position] ^= 1

    with pytest.raises(ValueError):
        open_protected_document(
            document_key=document_key,
            protected_document=bytes(modified_document),
        )


def test_open_protected_document_rejects_modified_version():
    document_key = bytes(range(16))
    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Confidential document contents",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    modified_document = bytearray(protected_document)
    document_version_position = 3 + 16
    modified_document[document_version_position] ^= 1

    with pytest.raises(ValueError):
        open_protected_document(
            document_key=document_key,
            protected_document=bytes(modified_document),
        )


def test_open_protected_document_rejects_modified_revision_id():
    document_key = bytes(range(16))
    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Confidential document contents",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    modified_document = bytearray(protected_document)
    revision_id_position = 3 + 16 + 8
    modified_document[revision_id_position] ^= 1

    with pytest.raises(ValueError):
        open_protected_document(
            document_key=document_key,
            protected_document=bytes(modified_document),
        )


def test_open_protected_document_rejects_modified_timestamp():
    document_key = bytes(range(16))
    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Confidential document contents",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    modified_document = bytearray(protected_document)
    document_timestamp_position = 3 + 16 + 8 + 16
    modified_document[document_timestamp_position] ^= 1

    with pytest.raises(ValueError):
        open_protected_document(
            document_key=document_key,
            protected_document=bytes(modified_document),
        )


def test_open_protected_document_rejects_modified_nonce():
    document_key = bytes(range(16))
    owner = "nora"
    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Confidential document contents",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner=owner,
    )

    modified_document = bytearray(protected_document)
    owner_bytes = owner.encode("utf-8")
    nonce_position = (
        3
        + 16
        + 8
        + 16
        + 8
        + 2
        + len(owner_bytes)
    )
    modified_document[nonce_position] ^= 1

    with pytest.raises(ValueError):
        open_protected_document(
            document_key=document_key,
            protected_document=bytes(modified_document),
        )


def test_protected_document_supports_empty_plaintext():
    document_key = bytes(range(16))
    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    opened_document = open_protected_document(
        document_key=document_key,
        protected_document=protected_document,
    )

    assert opened_document["plaintext"] == b""


def test_protected_document_supports_arabic_owner():
    document_key = bytes(range(16))
    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Arabic owner test",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="نورا",
    )

    opened_document = open_protected_document(
        document_key=document_key,
        protected_document=protected_document,
    )

    assert opened_document["owner"] == "نورا"
    assert opened_document["plaintext"] == b"Arabic owner test"


def test_parse_protected_document_rejects_extra_bytes():
    protected_document = serialize_protected_document(
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
        nonce=bytes(12),
        ciphertext=b"encrypted document",
        authentication_tag=bytes(16),
    )

    with pytest.raises(ValueError):
        parse_protected_document(protected_document + bytes([0]))


def test_parse_protected_document_rejects_wrong_object_type():
    protected_document = bytearray(
        serialize_protected_document(
            document_id=bytes(16),
            document_version=1,
            revision_id=bytes([1] * 16),
            document_timestamp=DOCUMENT_TIMESTAMP,
            owner="nora",
            nonce=bytes(12),
            ciphertext=b"encrypted document",
            authentication_tag=bytes(16),
        )
    )
    protected_document[1] = 99

    with pytest.raises(ValueError):
        parse_protected_document(bytes(protected_document))


def test_parse_protected_document_rejects_wrong_algorithm():
    protected_document = bytearray(
        serialize_protected_document(
            document_id=bytes(16),
            document_version=1,
            revision_id=bytes([1] * 16),
            document_timestamp=DOCUMENT_TIMESTAMP,
            owner="nora",
            nonce=bytes(12),
            ciphertext=b"encrypted document",
            authentication_tag=bytes(16),
        )
    )
    protected_document[2] = 99

    with pytest.raises(ValueError):
        parse_protected_document(bytes(protected_document))


def test_parse_protected_document_rejects_modified_ciphertext_length():
    owner = "nora"
    protected_document = bytearray(
        serialize_protected_document(
            document_id=bytes(16),
            document_version=1,
            revision_id=bytes([1] * 16),
            document_timestamp=DOCUMENT_TIMESTAMP,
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
        + 8
        + 2
        + len(owner_bytes)
        + 12
    )
    final_length_byte_position = ciphertext_length_position + 7
    protected_document[final_length_byte_position] ^= 1

    with pytest.raises(ValueError):
        parse_protected_document(bytes(protected_document))

def test_accept_protected_document_accepts_fresh_document(
    tmp_path,
    monkeypatch,
):
    state_file = tmp_path / "document_freshness_state.json"

    monkeypatch.setattr(
        document_freshness,
        "STATE_FILE",
        str(state_file),
    )

    document_key = bytes(range(16))
    plaintext = b"Fresh protected document"

    protected_document = protect_document(
        document_key=document_key,
        plaintext=plaintext,
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    opened_document = accept_protected_document(
        document_key=document_key,
        protected_document=protected_document,
    )

    assert opened_document["plaintext"] == plaintext
    assert opened_document["document_version"] == 1


def test_accept_protected_document_rejects_replay(
    tmp_path,
    monkeypatch,
):
    state_file = tmp_path / "document_freshness_state.json"

    monkeypatch.setattr(
        document_freshness,
        "STATE_FILE",
        str(state_file),
    )

    document_key = bytes(range(16))

    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Protected document",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    accept_protected_document(
        document_key=document_key,
        protected_document=protected_document,
    )

    with pytest.raises(ValueError):
        accept_protected_document(
            document_key=document_key,
            protected_document=protected_document,
        )


def test_accept_protected_document_accepts_newer_version(
    tmp_path,
    monkeypatch,
):
    state_file = tmp_path / "document_freshness_state.json"

    monkeypatch.setattr(
        document_freshness,
        "STATE_FILE",
        str(state_file),
    )

    document_key = bytes(range(16))
    document_id = bytes(16)

    first_document = protect_document(
        document_key=document_key,
        plaintext=b"Version one",
        document_id=document_id,
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    second_document = protect_document(
        document_key=document_key,
        plaintext=b"Version two",
        document_id=document_id,
        document_version=2,
        revision_id=bytes([2] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP + 1,
        owner="nora",
    )

    accept_protected_document(
        document_key=document_key,
        protected_document=first_document,
    )

    opened_document = accept_protected_document(
        document_key=document_key,
        protected_document=second_document,
    )

    assert opened_document["document_version"] == 2
    assert opened_document["plaintext"] == b"Version two"


def test_failed_authentication_does_not_commit_freshness(
    tmp_path,
    monkeypatch,
):
    state_file = tmp_path / "document_freshness_state.json"

    monkeypatch.setattr(
        document_freshness,
        "STATE_FILE",
        str(state_file),
    )

    document_key = bytes(range(16))

    protected_document = protect_document(
        document_key=document_key,
        plaintext=b"Authentic document",
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=DOCUMENT_TIMESTAMP,
        owner="nora",
    )

    modified_document = bytearray(protected_document)
    ciphertext_position = len(modified_document) - 16 - 1
    modified_document[ciphertext_position] ^= 1

    with pytest.raises(ValueError):
        accept_protected_document(
            document_key=document_key,
            protected_document=bytes(modified_document),
        )

    opened_document = accept_protected_document(
        document_key=document_key,
        protected_document=protected_document,
    )

    assert opened_document["plaintext"] == b"Authentic document"