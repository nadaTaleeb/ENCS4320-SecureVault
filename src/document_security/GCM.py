# Core helper functions for the AES-128-GCM implementation.

import secrets

from src.document_security.constants import GCM_NONCE_BYTES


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