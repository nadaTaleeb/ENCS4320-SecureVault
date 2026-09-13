import pytest

from src.document_security.GCM import generate_nonce, gf_multiply
from src.document_security.constants import GCM_NONCE_BYTES


def test_generate_nonce_returns_correct_size():
    nonce = generate_nonce()

    assert isinstance(nonce, bytes)
    assert len(nonce) == GCM_NONCE_BYTES

def test_gf_multiply_known_result():
    # Verify multiplication using a known AES-GCM field result.
    first_value = int(
        "0388dace60b6a392f328c2b971b2fe78",
        16,
    )

    second_value = int(
        "66e94bd4ef8a2c3b884cfa59ca342b2e",
        16,
    )

    expected_result = int(
        "5e2ec746917062882c85b0685353deb7",
        16,
    )

    actual_result = gf_multiply(
        first_value,
        second_value,
    )

    assert actual_result == expected_result


def test_gf_multiply_by_zero():
    # Multiplication by zero must produce zero.
    value = int(
        "66e94bd4ef8a2c3b884cfa59ca342b2e",
        16,
    )

    result = gf_multiply(value, 0)

    assert result == 0


def test_gf_multiply_rejects_invalid_values():
    # Values outside the unsigned 128-bit range must be rejected.
    value_too_large = 1 << 128

    with pytest.raises(ValueError):
        gf_multiply(-1, 0)

    with pytest.raises(ValueError):
        gf_multiply(0, value_too_large)
