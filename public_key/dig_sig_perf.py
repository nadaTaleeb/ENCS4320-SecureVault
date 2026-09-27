import statistics
import time
import platform
import sys
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import (
    ec, rsa, padding
)
from cryptography.hazmat.primitives import serialization

from ed25519 import generate_keypair, sign as ed_sign, verify as ed_verify


# ---------------- Configuration ----------------

WARMUP = 10
ITERATIONS = 100
MESSAGE = b"benchmark message for signature timing" * 10


def time_call(fn, warmup=WARMUP, iters=ITERATIONS):
    """Return timing statistics in microseconds over `iters` calls."""
    for _ in range(warmup):
        fn()

    samples = []
    for _ in range(iters):
        t0 = time.perf_counter_ns()
        fn()
        t1 = time.perf_counter_ns()
        samples.append((t1 - t0) / 1000.0)  # ns -> us

    return {
        "mean_us": statistics.mean(samples),
        "stdev_us": statistics.stdev(samples),
        "min_us": min(samples),
        "max_us": max(samples),
        "iters": iters,
    }


def fmt(label, r):
    return (f"{label:<28} "
            f"mean={r['mean_us']:>9.2f} us  "
            f"stdev={r['stdev_us']:>8.2f} us  "
            f"min={r['min_us']:>9.2f} us  "
            f"max={r['max_us']:>9.2f} us")


# ---------------- Ed25519 (your implementation) ----------------

def bench_ed25519():
    print("\n=== Ed25519 (EdDSA, from-scratch) ===")

    # Key generation — your generate_keypair takes a seed.
    def gen():
        generate_keypair(os.urandom(32))
    r = time_call(gen)
    print(fmt("Key generation", r))

    # Prepare one keypair and one signature for the sign/verify benchmarks.
    seed = os.urandom(32)
    pub = generate_keypair(seed)                 # your function returns the public key
    sig = ed_sign(seed, MESSAGE)                 # signing uses the seed

    # Signing
    r = time_call(lambda: ed_sign(seed, MESSAGE))
    print(fmt("Signing", r))

    # Verification
    def do_verify():
        if not ed_verify(pub, MESSAGE, sig):
            raise RuntimeError("verification failed during benchmark")
    r = time_call(do_verify)
    print(fmt("Verification", r))

    print(f"  public key size:   {len(pub)} bytes")
    print(f"  signature size:    {len(sig)} bytes")


# ---------------- ECDSA P-256 (reference) ----------------

def bench_p256():
    print("\n=== ECDSA P-256 (reference, cryptography lib) ===")

    r = time_call(lambda: ec.generate_private_key(ec.SECP256R1()))
    print(fmt("Key generation", r))

    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    sig = priv.sign(MESSAGE, ec.ECDSA(hashes.SHA256()))

    r = time_call(lambda: priv.sign(MESSAGE, ec.ECDSA(hashes.SHA256())))
    print(fmt("Signing", r))

    def do_verify():
        pub.verify(sig, MESSAGE, ec.ECDSA(hashes.SHA256()))
    r = time_call(do_verify)
    print(fmt("Verification", r))

    pub_bytes = pub.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    print(f"  public key size:   {len(pub_bytes)} bytes (uncompressed)")
    print(f"  signature size:    {len(sig)} bytes (DER-encoded)")


# ---------------- RSA-3072 (reference) ----------------

def bench_rsa3072():
    print("\n=== RSA-3072 (PSS, reference, cryptography lib) ===")

    r = time_call(
        lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072),
        warmup=2, iters=20,
    )
    print(fmt("Key generation", r) + "   (only 20 iterations)")

    priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pub = priv.public_key()
    pad = padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )
    sig = priv.sign(MESSAGE, pad, hashes.SHA256())

    r = time_call(lambda: priv.sign(MESSAGE, pad, hashes.SHA256()), iters=2000)
    print(fmt("Signing", r) + "   (2000 iterations)")

    def do_verify():
        pub.verify(sig, MESSAGE, pad, hashes.SHA256())
    r = time_call(do_verify, iters=5000)
    print(fmt("Verification", r) + "   (5000 iterations)")

    pub_bytes = pub.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.PKCS1,
    )
    print(f"  public key size:   {len(pub_bytes)} bytes")
    print(f"  signature size:    {len(sig)} bytes")


# ---------------- Environment ----------------

def print_environment():
    print("=" * 72)
    print("ENVIRONMENT")
    print("=" * 72)
    print(f"Platform:        {platform.platform()}")
    print(f"Processor:       {platform.processor()}")
    print(f"Machine:         {platform.machine()}")
    print(f"Python:          {sys.version.split()[0]}")
    print(f"CPU count:       {os.cpu_count()}")
    try:
        import cryptography
        print(f"cryptography:    {cryptography.__version__}")
    except ImportError:
        pass
    print("=" * 72)


if __name__ == "__main__":
    print_environment()
    bench_ed25519()
    bench_p256()
    bench_rsa3072()
    print("\nDone.")