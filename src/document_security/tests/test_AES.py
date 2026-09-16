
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
    expand_key,
    encrypt_block,
)
# Tests that bytes_to_state produces the correct AES  and raises ValueError for invalid block lengths.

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

        # Checks all 11 AES-128 round keys against NIST and rejects invalid key lengths.
def test_expand_key_known_results():
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")

    expected = [
        "2b7e151628aed2a6abf7158809cf4f3c",
        "a0fafe1788542cb123a339392a6c7605",
        "f2c295f27a96b9435935807a7359f67f",
        "3d80477d4716fe3e1e237e446d7a883b",
        "ef44a541a8525b7fb671253bdb0bad00",
        "d4d1c6f87c839d87caf2b8bc11f915bc",
        "6d88a37a110b3efddbf98641ca0093fd",
        "4e54f70e5f5fc9f384a64fb24ea6dc4f",
        "ead27321b58dbad2312bf5607f8d292f",
        "ac7766f319fadc2128d12941575c006e",
        "d014f9a8c9ee2589e13f0cc8b6630ca6",
    ]

    round_keys = expand_key(key)

    assert len(round_keys) == 11

    for i in range(11):
        assert state_to_bytes(round_keys[i]).hex() == expected[i]


@pytest.mark.parametrize("length", [0, 15, 17])
def test_expand_key_rejects_wrong_length(length):
    with pytest.raises(ValueError):
        expand_key(bytes(length))

        # Checks AES-128 block encryption against the NIST reference example.
def test_encrypt_block_known_result():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    expected = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

    assert encrypt_block(plaintext, key) == expected


@pytest.mark.parametrize("length", [0, 15, 17])
def test_encrypt_block_rejects_wrong_block_length(length):
    with pytest.raises(ValueError):
        encrypt_block(bytes(length), bytes(16))


@pytest.mark.parametrize("length", [0, 15, 17])
def test_encrypt_block_rejects_wrong_key_length(length):
    with pytest.raises(ValueError):
        encrypt_block(bytes(16), bytes(length))

