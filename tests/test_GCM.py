import pytest


from src.document_security.GCM import (
    generate_nonce,
    gf_multiply,
    gctr,
    ghash,
    inc32,
    zero_pad_for_ghash,
)
from src.document_security.constants import GCM_NONCE_BYTES


def test_generate_nonce_returns_correct_size():
    nonce = generate_nonce()

    assert isinstance(nonce, bytes)
    assert len(nonce) == GCM_NONCE_BYTES

def test_gf_multiply_known_result():
    # Verify multiplication using a known AES-GCM field result.
    first_value = int(
        "0388dace60b6a392f328c2b971b2fe78",
        16,
    )

    second_value = int(
        "66e94bd4ef8a2c3b884cfa59ca342b2e",
        16,
    )

    expected_result = int(
        "5e2ec746917062882c85b0685353deb7",
        16,
    )

    actual_result = gf_multiply(
        first_value,
        second_value,
    )

    assert actual_result == expected_result


def test_gf_multiply_by_zero():
    # Multiplication by zero must produce zero.
    value = int(
        "66e94bd4ef8a2c3b884cfa59ca342b2e",
        16,
    )

    result = gf_multiply(value, 0)

    assert result == 0


def test_gf_multiply_rejects_invalid_values():
    # Values outside the unsigned 128-bit range must be rejected.
    value_too_large = 1 << 128

    with pytest.raises(ValueError):
        gf_multiply(-1, 0)

    with pytest.raises(ValueError):
        gf_multiply(0, value_too_large)

def test_zero_pad_for_ghash_adds_required_zeros():
    # Three bytes require thirteen zero bytes.
    data = bytes([0xAA, 0xBB, 0xCC])

    padded_data = zero_pad_for_ghash(data)

    assert len(padded_data) == 16
    assert padded_data[:3] == data
    assert padded_data[3:] == bytes(13)


def test_zero_pad_for_ghash_keeps_complete_blocks():
    # Complete 16-byte blocks must not be changed.
    data = bytes(range(16))

    padded_data = zero_pad_for_ghash(data)

    assert padded_data == data


def test_zero_pad_for_ghash_keeps_empty_data_empty():
    # Empty input does not create an unnecessary block.
    data = b""

    padded_data = zero_pad_for_ghash(data)

    assert padded_data == b""

def test_ghash_empty_data_returns_zero_block():
    # GHASH of an empty block sequence must be zero.
    hash_subkey = bytes.fromhex(
        "66e94bd4ef8a2c3b884cfa59ca342b2e"
    )

    result = ghash(hash_subkey, b"")

    assert result == bytes(16)


def test_ghash_one_block_known_result():
    # Verify GHASH processing for one known 128-bit block.
    hash_subkey = bytes.fromhex(
        "66e94bd4ef8a2c3b884cfa59ca342b2e"
    )

    data = bytes.fromhex(
        "0388dace60b6a392f328c2b971b2fe78"
    )

    expected_result = bytes.fromhex(
        "5e2ec746917062882c85b0685353deb7"
    )

    result = ghash(hash_subkey, data)

    assert result == expected_result


def test_ghash_two_blocks_known_result():
    # Verify repeated GHASH processing over two blocks.
    hash_subkey = bytes.fromhex(
        "66e94bd4ef8a2c3b884cfa59ca342b2e"
    )

    first_block = bytes.fromhex(
        "0388dace60b6a392f328c2b971b2fe78"
    )

    length_block = bytes.fromhex(
        "00000000000000000000000000000080"
    )

    data = first_block + length_block

    expected_result = bytes.fromhex(
        "f38cbb1ad69223dcc3457ae5b6b0f885"
    )

    result = ghash(hash_subkey, data)

    assert result == expected_result


def test_ghash_rejects_invalid_lengths():
    # GHASH requires a 16-byte H and complete data blocks.
    valid_hash_subkey = bytes(16)
    invalid_hash_subkey = bytes(15)

    with pytest.raises(ValueError):
        ghash(invalid_hash_subkey, bytes(16))

    with pytest.raises(ValueError):
        ghash(valid_hash_subkey, bytes(15))

def test_gctr_known_aes_gcm_result():
    # Verify GCTR using the NIST all-zero AES-128 example.
    key = bytes(16)
    nonce = bytes(12)

    initial_counter = (
        nonce + bytes.fromhex("00000002")
    )

    plaintext = bytes(16)

    expected_ciphertext = bytes.fromhex(
        "0388dace60b6a392f328c2b971b2fe78"
    )

    ciphertext = gctr(
        key,
        initial_counter,
        plaintext,
    )

    assert ciphertext == expected_ciphertext


def test_gctr_supports_partial_block():
    # GCTR must process a final block without adding plaintext padding.
    key = bytes(16)
    nonce = bytes(12)

    initial_counter = (
        nonce + bytes.fromhex("00000002")
    )

    plaintext = bytes(5)

    expected_ciphertext = bytes.fromhex(
        "0388dace60"
    )

    ciphertext = gctr(
        key,
        initial_counter,
        plaintext,
    )

    assert ciphertext == expected_ciphertext
    assert len(ciphertext) == len(plaintext)


def test_gctr_encrypts_and_decrypts_multiple_blocks():
    # Applying GCTR twice with the same key and counter recovers the input.
    key = bytes.fromhex(
        "000102030405060708090a0b0c0d0e0f"
    )

    initial_counter = bytes.fromhex(
        "00112233445566778899aabb00000002"
    )

    plaintext = (
        b"SecureVault document with more than one block."
    )

    ciphertext = gctr(
        key,
        initial_counter,
        plaintext,
    )

    recovered_plaintext = gctr(
        key,
        initial_counter,
        ciphertext,
    )

    assert ciphertext != plaintext
    assert recovered_plaintext == plaintext


def test_gctr_empty_data_returns_empty_bytes():
    # Empty data must produce empty output.
    key = bytes(16)
    initial_counter = bytes(16)

    result = gctr(
        key,
        initial_counter,
        b"",
    )

    assert result == b""


def test_gctr_rejects_invalid_lengths():
    # GCTR must reject invalid AES key and counter lengths.
    with pytest.raises(ValueError):
        gctr(
            bytes(15),
            bytes(16),
            b"data",
        )

    with pytest.raises(ValueError):
        gctr(
            bytes(16),
            bytes(15),
            b"data",
        )