#Core helper functions for the AES-128-GCM implementation.

import secrets

from src.document_security.constants import GCM_NONCE_BYTES


def generate_nonce() -> bytes:
   #Generate a fresh 96-bit nonce for AES-GCM
    return secrets.token_bytes(GCM_NONCE_BYTES)


def inc32(counter_block: bytes) -> bytes:
    #Increment the rightmost 32 bits of a 16-byte GCM counter block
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