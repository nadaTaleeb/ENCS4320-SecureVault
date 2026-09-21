from public_key.Curve25519 import x25519
import os

def generate_keypair():
    private_key = os.urandom(32)                     
    base_point = (9).to_bytes(32, "little")
    public_key = x25519(private_key, base_point)
    return private_key, public_key

def compute_shared_secret(my_private_key, their_public_key):
    return x25519(my_private_key, their_public_key)
