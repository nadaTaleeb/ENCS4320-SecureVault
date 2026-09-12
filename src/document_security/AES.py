#AES-128 block encryption.The AES state is filled column by column.
# Converts a 16-byte block into the AES 4x4 state using column-major ordering; rejects any other block length.

def bytes_to_state(block: bytes) -> list[list[int]]:
    """Convert a 16-byte block into an AES state."""
    if len(block) != 16:
        raise ValueError("AES requires exactly 16 bytes")

    state = []

    for row in range(4):
        current_row = []

        for column in range(4):
            index = 4 * column + row
            current_row.append(block[index])

        state.append(current_row)

    return state

def state_to_bytes(state: list[list[int]]) -> bytes:
    # Converts a 4x4 AES state back to bytes in column-major order.
    if len(state) != 4 or any(len(row) != 4 for row in state):
        raise ValueError("AES state must have exactly 4 rows and 4 columns")

    output = []

    for column in range(4):
        for row in range(4):
            output.append(state[row][column])

    return bytes(output)

def add_round_key(
    state: list[list[int]],
    round_key: list[list[int]]
) -> list[list[int]]:
    # XORs each state byte with the corresponding round-key byte.
    result = []

    for row in range(4):
        current_row = []

        for column in range(4):
            value = state[row][column] ^ round_key[row][column]
            current_row.append(value)

        result.append(current_row)

    return result