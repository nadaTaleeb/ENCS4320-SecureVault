
# Core helper functions for the AES-128-GCM implementation.

import secrets

from src.document_security.AES import encrypt_block
from src.document_security.constants import (
    AES_BLOCK_BYTES,
    AES_KEY_BYTES,
    GCM_NONCE_BYTES,
    GCM_TAG_BYTES,
)

def generate_nonce() -> bytes:
    # Generate a fresh 96-bit nonce for AES-GCM.
    return secrets.token_bytes(GCM_NONCE_BYTES)


def inc32(counter_block: bytes) -> bytes:
    # Increment the rightmost 32 bits of a 16-byte GCM counter block.
    if len(counter_block) != AES_BLOCK_BYTES:
        raise ValueError(
            "GCM counter block must contain exactly 16 bytes"
        )

    prefix = counter_block[:12]

    counter = int.from_bytes(
        counter_block[12:],
        byteorder="big",
    )

    counter = (counter + 1) % (1 << 32)

    return prefix + counter.to_bytes(
        4,
        byteorder="big",
    )


def gf_multiply(first_value: int, second_value: int) -> int:
    # Multiply two 128-bit values in the finite field used by GCM.

    minimum_value = 0
    maximum_value = (1 << 128) - 1

    # Check that the first value fits inside 128 bits.
    if first_value < minimum_value:
        raise ValueError(
            "The first value must be a 128-bit unsigned integer"
        )

    if first_value > maximum_value:
        raise ValueError(
            "The first value must be a 128-bit unsigned integer"
        )

    # Check that the second value fits inside 128 bits.
    if second_value < minimum_value:
        raise ValueError(
            "The second value must be a 128-bit unsigned integer"
        )

    if second_value > maximum_value:
        raise ValueError(
            "The second value must be a 128-bit unsigned integer"
        )

    # This constant is used for reduction inside GF(2^128).
    reduction_constant = (
        0xE1000000000000000000000000000000
    )

    # The result begins at zero.
    result = 0

    # This value begins as the second input.
    current_value = second_value

    # Process the 128 bits from left to right.
    for bit_position in range(128):
        shift_amount = 127 - bit_position

        current_bit = first_value >> shift_amount
        current_bit = current_bit & 1

        # Add the current value when the selected bit is one.
        if current_bit == 1:
            result = result ^ current_value

        # Save the final bit before shifting.
        least_significant_bit = current_value & 1

        # Shift the current value one position to the right.
        current_value = current_value >> 1

        # Apply reduction when the removed bit was one.
        if least_significant_bit == 1:
            current_value = (
                current_value ^ reduction_constant
            )

    return result


def zero_pad_for_ghash(data: bytes) -> bytes:
    # Add zero bytes until the length is a multiple of 16 bytes.
    remainder = len(data) % AES_BLOCK_BYTES

    # Complete blocks do not require additional padding.
    if remainder == 0:
        return data

    padding_length = AES_BLOCK_BYTES - remainder
    padding = bytes(padding_length)

    return data + padding


def ghash(hash_subkey: bytes, data: bytes) -> bytes:
    # Calculate GHASH over complete 16-byte data blocks.

    if len(hash_subkey) != AES_BLOCK_BYTES:
        raise ValueError(
            "The GHASH subkey must contain exactly 16 bytes"
        )

    if len(data) % AES_BLOCK_BYTES != 0:
        raise ValueError(
            "GHASH data must contain complete 16-byte blocks"
        )

    # Convert the hash subkey H into a 128-bit integer.
    hash_subkey_value = int.from_bytes(
        hash_subkey,
        byteorder="big",
    )

    # GHASH begins with Y0 equal to zero.
    current_hash = 0

    # Process the data one 16-byte block at a time.
    for block_start in range(
        0,
        len(data),
        AES_BLOCK_BYTES,
    ):
        block_end = block_start + AES_BLOCK_BYTES

        current_block = data[
            block_start:block_end
        ]

        current_block_value = int.from_bytes(
            current_block,
            byteorder="big",
        )

        # Combine the previous hash with the current block.
        combined_value = (
            current_hash ^ current_block_value
        )

        # Multiply the combined value by the GHASH subkey H.
        current_hash = gf_multiply(
            combined_value,
            hash_subkey_value,
        )

    return current_hash.to_bytes(
        AES_BLOCK_BYTES,
        byteorder="big",
    )


def gctr(
    key: bytes,
    initial_counter_block: bytes,
    data: bytes,
) -> bytes:
    # Encrypt or decrypt data using the GCM counter construction.

    if len(key) != AES_KEY_BYTES:
        raise ValueError(
            "GCTR requires a 16-byte AES-128 key"
        )

    if len(initial_counter_block) != AES_BLOCK_BYTES:
        raise ValueError(
            "The initial counter block must contain exactly 16 bytes"
        )

    # Empty input produces empty output.
    if len(data) == 0:
        return b""

    # bytearray allows output bytes to be appended gradually.
    output = bytearray()

    # Begin with the supplied counter block.
    current_counter_block = initial_counter_block

    # Process the data one block at a time.
    for block_start in range(
        0,
        len(data),
        AES_BLOCK_BYTES,
    ):
        block_end = block_start + AES_BLOCK_BYTES

        # The final block may contain fewer than 16 bytes.
        current_data_block = data[
            block_start:block_end
        ]

        # Encrypt the counter to produce the keystream block.
        keystream_block = encrypt_block(
            current_counter_block,
            key,
        )

        # XOR every data byte with its corresponding keystream byte.
        for byte_position in range(
            len(current_data_block)
        ):
            data_byte = current_data_block[
                byte_position
            ]

            keystream_byte = keystream_block[
                byte_position
            ]

            output_byte = (
                data_byte ^ keystream_byte
            )

            output.append(output_byte)

        # Prepare the counter for the next block.
        current_counter_block = inc32(
            current_counter_block
        )

    return bytes(output)
def build_j0(nonce: bytes) -> bytes:
    # Build the initial 16-byte GCM block from a 12-byte nonce.

    if len(nonce) != GCM_NONCE_BYTES:
        raise ValueError(
            "AES-GCM requires a 12-byte nonce"
        )

    # For a 96-bit nonce, NIST defines J0 as nonce || 0x00000001.
    counter_suffix = bytes.fromhex(
        "00000001"
    )

    j0 = nonce + counter_suffix

    return j0
def build_ghash_input(
    aad: bytes,
    ciphertext: bytes,
) -> bytes:
    # Build the authenticated input required by AES-GCM.

    padded_aad = zero_pad_for_ghash(aad)

    padded_ciphertext = zero_pad_for_ghash(
        ciphertext
    )

    # GCM stores both lengths in bits, not bytes.
    aad_bit_length = len(aad) * 8
    ciphertext_bit_length = (
        len(ciphertext) * 8
    )

    # Each length occupies exactly 8 bytes.
    aad_length_field = aad_bit_length.to_bytes(
        8,
        byteorder="big",
    )

    ciphertext_length_field = (
        ciphertext_bit_length.to_bytes(
            8,
            byteorder="big",
        )
    )

    length_block = (
        aad_length_field
        + ciphertext_length_field
    )

    return (
        padded_aad
        + padded_ciphertext
        + length_block
    )

def gcm_encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> tuple[bytes, bytes]:
    # Encrypt plaintext and produce a 16-byte authentication tag.

    if len(key) != AES_KEY_BYTES:
        raise ValueError(
            "AES-GCM requires a 16-byte AES-128 key"
        )

    if len(nonce) != GCM_NONCE_BYTES:
        raise ValueError(
            "AES-GCM requires a 12-byte nonce"
        )

    # H is produced by encrypting one all-zero block.
    zero_block = bytes(AES_BLOCK_BYTES)

    hash_subkey = encrypt_block(
        zero_block,
        key,
    )

    # Build J0 from the 12-byte nonce.
    j0 = build_j0(nonce)

    # Plaintext encryption begins with inc32(J0).
    first_counter_block = inc32(j0)

    ciphertext = gctr(
        key,
        first_counter_block,
        plaintext,
    )

    # Authenticate the AAD, ciphertext, and their bit lengths.
    ghash_input = build_ghash_input(
        aad,
        ciphertext,
    )

    hash_result = ghash(
        hash_subkey,
        ghash_input,
    )

    # Encrypting the GHASH result from J0 produces the tag.
    full_tag = gctr(
        key,
        j0,
        hash_result,
    )

    authentication_tag = full_tag[
        :GCM_TAG_BYTES
    ]

    return ciphertext, authentication_tag

def gcm_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    authentication_tag: bytes,
    aad: bytes = b"",
) -> bytes:
    # Verify the authentication tag before releasing any plaintext.

    if len(key) != AES_KEY_BYTES:
        raise ValueError(
            "AES-GCM requires a 16-byte AES-128 key"
        )

    if len(nonce) != GCM_NONCE_BYTES:
        raise ValueError(
            "AES-GCM requires a 12-byte nonce"
        )

    if len(authentication_tag) != GCM_TAG_BYTES:
        raise ValueError(
            "AES-GCM requires a 16-byte authentication tag"
        )

    # Produce the GHASH subkey H.
    zero_block = bytes(AES_BLOCK_BYTES)

    hash_subkey = encrypt_block(
        zero_block,
        key,
    )

    # Rebuild the J0 value used during encryption.
    j0 = build_j0(nonce)

    # Authenticate the received AAD and ciphertext.
    ghash_input = build_ghash_input(
        aad,
        ciphertext,
    )

    hash_result = ghash(
        hash_subkey,
        ghash_input,
    )

    # Calculate the expected authentication tag.
    full_expected_tag = gctr(
        key,
        j0,
        hash_result,
    )

    expected_tag = full_expected_tag[
        :GCM_TAG_BYTES
    ]

    # Compare the received and expected tags safely.
    tags_match = secrets.compare_digest(
        authentication_tag,
        expected_tag,
    )

    if tags_match is False:
        raise ValueError(
            "AES-GCM authentication failed"
        )

    # Decrypt only after successful authentication.
    first_counter_block = inc32(j0)

    plaintext = gctr(
        key,
        first_counter_block,
        ciphertext,
    )

    return plaintext