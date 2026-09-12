"""AES-128 block encryption.The AES state is filled column by column.
"""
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