# Tests for the high-level document encryption helpers.

from src.document_security.document_crypto import generate_document_key
from src.document_security.constants import AES_KEY_BYTES


def test_generate_document_key_returns_correct_size():
    document_key = generate_document_key()

    assert isinstance(document_key, bytes)
    assert len(document_key) == AES_KEY_BYTES


def test_generate_document_key_returns_fresh_keys():
    first_key = generate_document_key()
    second_key = generate_document_key()

    assert first_key != second_key