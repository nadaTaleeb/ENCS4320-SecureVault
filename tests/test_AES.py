# Tests that bytes_to_state produces the correct AES  and raises ValueError for invalid block lengths.

import pytest

from src.document_security.AES import bytes_to_state, state_to_bytes



def test_bytes_to_state_layout():
    block = bytes(range(16))

    expected = [
        [0, 4, 8, 12],
        [1, 5, 9, 13],
        [2, 6, 10, 14],
        [3, 7, 11, 15],
    ]

    assert bytes_to_state(block) == expected


@pytest.mark.parametrize("length", [0, 15, 17])
def test_bytes_to_state_rejects_wrong_length(length):
    with pytest.raises(ValueError):
        bytes_to_state(bytes(length))

        
# Tests column-major output, round-trip conversion, and invalid state shapes.

def test_state_to_bytes_layout():
    state = [
        [0, 4, 8, 12],
        [1, 5, 9, 13],
        [2, 6, 10, 14],
        [3, 7, 11, 15],
    ]

    assert state_to_bytes(state) == bytes(range(16))


def test_state_conversion_round_trip():
    original = bytes.fromhex("00112233445566778899aabbccddeeff")

    assert state_to_bytes(bytes_to_state(original)) == original


@pytest.mark.parametrize("state", [
    [],
    [[0] * 4 for _ in range(3)],
    [[0] * 3 for _ in range(4)],
    [[0] * 4, [0] * 4, [0] * 4, [0] * 5],
])
def test_state_to_bytes_rejects_wrong_shape(state):
    with pytest.raises(ValueError):
        state_to_bytes(state)