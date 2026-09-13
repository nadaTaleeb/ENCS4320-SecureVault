from src.document_security.GCM import generate_nonce
from src.document_security.constants import GCM_NONCE_BYTES


def test_generate_nonce_returns_correct_size():
    nonce = generate_nonce()

    assert isinstance(nonce, bytes)
    assert len(nonce) == GCM_NONCE_BYTES