import pytest
import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from GCM import (
    build_ghash_input,
    build_j0,
    generate_nonce,
    gf_multiply,
    gcm_decrypt,
    gcm_encrypt,
    gctr,
    ghash,
    inc32,
    zero_pad_for_ghash,
)
from constants import GCM_NONCE_BYTES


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

def test_build_j0_known_result():
    # A 12-byte nonce must be followed by the fixed value 00000001.
    nonce = bytes.fromhex(
        "00112233445566778899aabb"
    )

    expected_j0 = bytes.fromhex(
        "00112233445566778899aabb00000001"
    )

    actual_j0 = build_j0(nonce)

    assert actual_j0 == expected_j0
    assert len(actual_j0) == 16


def test_build_j0_rejects_invalid_nonce_lengths():
    # Only the selected 12-byte nonce length is accepted.
    invalid_lengths = [
        0,
        11,
        13,
    ]

    for invalid_length in invalid_lengths:
        invalid_nonce = bytes(invalid_length)

        with pytest.raises(ValueError):
            build_j0(invalid_nonce)

def test_build_ghash_end_input_known_layout():
    # Verify AAD padding, ciphertext padding, and bit-length fields.
    aad = bytes.fromhex(
        "010203"
    )

    ciphertext = bytes.fromhex(
        "aabbccddee"
    )

    expected_result = bytes.fromhex(
        # AAD followed by thirteen zero bytes.
        "01020300000000000000000000000000"
        # Ciphertext followed by eleven zero bytes.
        "aabbccddee0000000000000000000000"
        # AAD length is 24 bits.
        "0000000000000018"
        # Ciphertext length is 40 bits.
        "0000000000000028"
    )

    actual_result = build_ghash_input(
        aad,
        ciphertext,
    )

    assert actual_result == expected_result
    assert len(actual_result) == 48

def test_gcm_encrypt_empty_plaintext_known_result():
    # Verify AES-GCM with an empty plaintext and empty AAD.
    key = bytes(16)
    nonce = bytes(12)

    expected_ciphertext = b""

    expected_tag = bytes.fromhex(
        "58e2fccefa7e3061367f1d57a4e7455a"
    )

    ciphertext, tag = gcm_encrypt(
        key,
        nonce,
        b"",
        b"",
    )

    assert ciphertext == expected_ciphertext
    assert tag == expected_tag


def test_gcm_encrypt_one_block_known_result():
    # Verify AES-GCM with one all-zero plaintext block.
    key = bytes(16)
    nonce = bytes(12)
    plaintext = bytes(16)

    expected_ciphertext = bytes.fromhex(
        "0388dace60b6a392f328c2b971b2fe78"
    )

    expected_tag = bytes.fromhex(
        "ab6e47d42cec13bdf53a67b21257bddf"
    )

    ciphertext, tag = gcm_encrypt(
        key,
        nonce,
        plaintext,
        b"",
    )

    assert ciphertext == expected_ciphertext
    assert tag == expected_tag

def test_gcm_decrypt_known_result():
    # Decrypt the known NIST AES-GCM result.
    key = bytes(16)
    nonce = bytes(12)

    ciphertext = bytes.fromhex(
        "0388dace60b6a392f328c2b971b2fe78"
    )

    authentication_tag = bytes.fromhex(
        "ab6e47d42cec13bdf53a67b21257bddf"
    )

    expected_plaintext = bytes(16)

    plaintext = gcm_decrypt(
        key,
        nonce,
        ciphertext,
        authentication_tag,
        b"",
    )

    assert plaintext == expected_plaintext


def test_gcm_encrypt_decrypt_round_trip_with_aad():
    # Encryption followed by authenticated decryption must recover the input.
    key = bytes.fromhex(
        "000102030405060708090a0b0c0d0e0f"
    )

    nonce = bytes.fromhex(
        "101112131415161718191a1b"
    )

    plaintext = (
        b"SecureVault protected document contents."
    )

    aad = (
        b"document-id=123;version=1"
    )

    ciphertext, tag = gcm_encrypt(
        key,
        nonce,
        plaintext,
        aad,
    )

    recovered_plaintext = gcm_decrypt(
        key,
        nonce,
        ciphertext,
        tag,
        aad,
    )

    assert recovered_plaintext == plaintext


def test_gcm_decrypt_rejects_modified_ciphertext():
    # Changing one ciphertext bit must cause authentication failure.
    key = bytes(16)
    nonce = bytes(12)
    plaintext = b"Protected document"
    aad = b"document-id=123"

    ciphertext, tag = gcm_encrypt(
        key,
        nonce,
        plaintext,
        aad,
    )

    modified_ciphertext = bytearray(ciphertext)
    modified_ciphertext[0] ^= 0x01

    with pytest.raises(
        ValueError,
        match="authentication failed",
    ):
        gcm_decrypt(
            key,
            nonce,
            bytes(modified_ciphertext),
            tag,
            aad,
        )


def test_gcm_decrypt_rejects_modified_aad():
    # Changing authenticated metadata must cause authentication failure.
    key = bytes(16)
    nonce = bytes(12)
    plaintext = b"Protected document"
    aad = b"document-version=1"

    ciphertext, tag = gcm_encrypt(
        key,
        nonce,
        plaintext,
        aad,
    )

    modified_aad = b"document-version=2"

    with pytest.raises(
        ValueError,
        match="authentication failed",
    ):
        gcm_decrypt(
            key,
            nonce,
            ciphertext,
            tag,
            modified_aad,
        )


def test_gcm_decrypt_rejects_modified_tag():
    # Changing one tag bit must prevent plaintext release.
    key = bytes(16)
    nonce = bytes(12)
    plaintext = b"Protected document"
    aad = b"document-id=123"

    ciphertext, tag = gcm_encrypt(
        key,
        nonce,
        plaintext,
        aad,
    )

    modified_tag = bytearray(tag)
    modified_tag[0] ^= 0x01

    with pytest.raises(
        ValueError,
        match="authentication failed",
    ):
        gcm_decrypt(
            key,
            nonce,
            ciphertext,
            bytes(modified_tag),
            aad,
        )