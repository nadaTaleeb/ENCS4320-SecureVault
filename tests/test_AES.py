# Tests that bytes_to_state produces the correct AES  and raises ValueError for invalid block lengths.

import pytest

from src.document_security.AES import bytes_to_state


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