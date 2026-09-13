# Core helper functions for the AES-128-GCM implementation.

import secrets

from src.document_security.constants import (
    AES_BLOCK_BYTES,
    GCM_NONCE_BYTES,
)

def generate_nonce() -> bytes:
    # Generate a fresh 96-bit nonce for AES-GCM.
    return secrets.token_bytes(GCM_NONCE_BYTES)


def inc32(counter_block: bytes) -> bytes:
    # Increment the rightmost 32 bits of a 16-byte GCM counter block.
    if len(counter_block) != 16:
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
    # Add zero bytes until the data length is a multiple of 16 bytes
    remainder = len(data) % AES_BLOCK_BYTES

    # No padding is required when the data already contains complete blocks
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

    # Convert the 16-byte hash subkey H into a 128-bit integer.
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