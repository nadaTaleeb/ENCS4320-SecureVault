# Tests that bytes_to_state produces the correct AES  and raises ValueError for invalid block lengths.

import pytest


from src.document_security.AES import (
    bytes_to_state,
    state_to_bytes,
    add_round_key,
    sub_bytes,
    shift_rows,
    xtime,
    mix_columns,
    rot_word,
    sub_word,
)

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

# Checks AddRoundKey against a known AES example.
def test_add_round_key_known_result():
    state = bytes_to_state(
        bytes.fromhex("00112233445566778899aabbccddeeff")
    )
    round_key = bytes_to_state(
        bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    )

    result = add_round_key(state, round_key)

    expected = bytes.fromhex("00102030405060708090a0b0c0d0e0f0")

    assert state_to_bytes(result) == expected      


# Checks SubBytes against the first-round AES example in NIST FIPS 197.
def test_sub_bytes_known_result():
    state = bytes_to_state(
        bytes.fromhex("00102030405060708090a0b0c0d0e0f0")
    )

    result = sub_bytes(state)

    expected = bytes.fromhex("63cab7040953d051cd60e0e7ba70e18c")

    assert state_to_bytes(result) == expected

# Checks ShiftRows against the first-round AES example in NIST FIPS 197.
def test_shift_rows_known_result():
    state = bytes_to_state(
        bytes.fromhex("63cab7040953d051cd60e0e7ba70e18c")
    )

    result = shift_rows(state)

    expected = bytes.fromhex("6353e08c0960e104cd70b751bacad0e7")

    assert state_to_bytes(result) == expected

    # Tests AES multiplication by 0x02, including reduction and boundary values.
@pytest.mark.parametrize("value, expected", [
    (0x57, 0xAE),
    (0x83, 0x1D),
    (0x00, 0x00),
    (0x80, 0x1B),
    (0xFF, 0xE5),
])
def test_xtime_known_results(value, expected):
    assert xtime(value) == expected

 # Checks MixColumns against the first-round AES example in NIST FIPS 197.
def test_mix_columns_known_result():
    state = bytes_to_state(
        bytes.fromhex("6353e08c0960e104cd70b751bacad0e7")
    )

    result = mix_columns(state)

    expected = bytes.fromhex("5f72641557f5bc92f7be3b291db9f91a")

    assert state_to_bytes(result) == expected

# Tests RotWord's left rotation and rejection of invalid word lengths.
def test_rot_word_known_result():
    word = [0x09, 0xCF, 0x4F, 0x3C]

    assert rot_word(word) == [0xCF, 0x4F, 0x3C, 0x09]


@pytest.mark.parametrize("length", [0, 3, 5])
def test_rot_word_rejects_wrong_length(length):
    with pytest.raises(ValueError):
        rot_word([0] * length)


        # Tests SubWord substitution and rejection of invalid word lengths.
def test_sub_word_known_result():
    word = [0xCF, 0x4F, 0x3C, 0x09]

    assert sub_word(word) == [0x8A, 0x84, 0xEB, 0x01]


@pytest.mark.parametrize("length", [0, 3, 5])
def test_sub_word_rejects_wrong_length(length):
    with pytest.raises(ValueError):
        sub_word([0] * length)