import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from credentials.signup import sign_up
from private_key_protection import unwrap_private_key
from public_key.Curve25519 import x25519
from public_key.ed25519 import generate_keypair as generate_ed25519_public_key
users = {}

success, message = sign_up("nada123", "correctpassword", users)

if success == True and message == "Sign-up successful":
    print("Test 1 passed: Normal sign-up succeeds")
else:
    print("Test 1 failed: Normal sign-up succeeds")

record = users["nada123"]

recovered_private_key = unwrap_private_key(
    record.encrypted_x25519_private_key,
    record.x25519_nonce,
    record.x25519_authentication_tag,
    "correctpassword",
    record.salt,
    record.iterations,
    "nada123",
    "x25519"
)

base_point = (9).to_bytes(32, "little")
regenerated_public_key = x25519(recovered_private_key, base_point)

if regenerated_public_key == record.x25519_public_key:
    print("Test 2 passed: Recovered private key matches the stored public key")
else:
    print("Test 2 failed: Recovered private key matches the stored public key")

try:
    unwrap_private_key(
        record.encrypted_x25519_private_key,
        record.x25519_nonce,
        record.x25519_authentication_tag,
        "wrongpassword",
        record.salt,
        record.iterations,
        "nada123",
        "x25519"
    )
    print("Test 3 failed: Wrong password rejected")
except ValueError:
    print("Test 3 passed: Wrong password rejected")

success, message = sign_up("", "correctpassword", users)

if success == False and message == "Unable to create account":
    print("Test 4 passed: Empty username rejected")
else:
    print("Test 4 failed: Empty username rejected")

success, message = sign_up("   ", "correctpassword", users)

if success == False and message == "Unable to create account":
    print("Test 5 passed: Whitespace-only username rejected")
else:
    print("Test 5 failed: Whitespace-only username rejected")

success, message = sign_up("someuser", "", users)

if success == False and message == "Unable to create account":
    print("Test 6 passed: Empty password rejected")
else:
    print("Test 6 failed: Empty password rejected")

success, message = sign_up("someuser", "short", users)

if success == False and message == "Unable to create account":
    print("Test 7 passed: Too-short password rejected")
else:
    print("Test 7 failed: Too-short password rejected")

long_password = "a" * 129
success, message = sign_up("someuser", long_password, users)

if success == False and message == "Unable to create account":
    print("Test 8 passed: Too-long password rejected")
else:
    print("Test 8 failed: Too-long password rejected")

max_password = "a" * 128
success, message = sign_up("maxpassworduser", max_password, users)

if success == True and message == "Sign-up successful":
    print("Test 9 passed: Password at maximum length accepted")
else:
    print("Test 9 failed: Password at maximum length accepted")

success, message = sign_up("ab", "correctpassword", users)

if success == False and message == "Unable to create account":
    print("Test 10 passed: Too-short username rejected")
else:
    print("Test 10 failed: Too-short username rejected")

long_username = "a" * 31
success, message = sign_up(long_username, "correctpassword", users)

if success == False and message == "Unable to create account":
    print("Test 11 passed: Too-long username rejected")
else:
    print("Test 11 failed: Too-long username rejected")

success, message = sign_up("<script>", "correctpassword", users)

if success == False and message == "Unable to create account":
    print("Test 12 passed: Invalid characters in username rejected")
else:
    print("Test 12 failed: Invalid characters in username rejected")


success, message = sign_up("nada 123", "correctpassword", users)

if success == False and message == "Unable to create account":
    print("Test 13 passed: Username with embedded spaces rejected")
else:
    print("Test 13 failed: Username with embedded spaces rejected")


success, message = sign_up("nada123", "anotherpassword", users)

if success == False and message == "Unable to create account":
    print("Test 14 passed: Duplicate username rejected")
else:
    print("Test 14 failed: Duplicate username rejected")


success, message = sign_up("  NADA123  ", "anotherpassword", users)

if success == False and message == "Unable to create account":
    print("Test 15 passed: Duplicate username with different case rejected")
else:
    print("Test 15 failed: Duplicate username with different case rejected")


success, message = sign_up("  UPPERCASE123  ", "correctpassword", users)

if success == True and "uppercase123" in users and "UPPERCASE123" not in users:
    print("Test 16 passed: Username stored normalized (lowercase, stripped)")
else:
    print("Test 16 failed: Username stored normalized (lowercase, stripped)")

success, message = sign_up(12345, "correctpassword", users)

if success == False and message == "Unable to create account":
    print("Test 17 passed: Non-string username rejected")
else:
    print("Test 17 failed: Non-string username rejected")


success, message = sign_up("validuser1", 12345678, users)

if success == False and message == "Unable to create account":
    print("Test 18 passed: Non-string password rejected")
else:
    print("Test 18 failed: Non-string password rejected")


success1, _ = sign_up("userone", "correctpassword", users)
success2, _ = sign_up("usertwo", "correctpassword", users)

if users["userone"].salt != users["usertwo"].salt:
    print("Test 19 passed: Each user gets a unique salt")
else:
    print("Test 19 failed: Each user gets a unique salt")

if users["userone"].x25519_public_key != users["usertwo"].x25519_public_key:
    print("Test 20 passed: Each user gets a unique keypair")
else:
    print("Test 20 failed: Each user gets a unique keypair")


import credentials.signup as signup_module

def broken_wrap_private_key(*args, **kwargs):
    raise ValueError("simulated internal bug")

original_wrap_private_key = signup_module.wrap_private_key
signup_module.wrap_private_key = broken_wrap_private_key

try:
    success, message = sign_up("brandnewuser", "correctpassword", users)
    if success == False and message == "Unable to create account":
        print("Test 21 passed: Internal failure returns a clean generic message")
    else:
        print("Test 21 failed: Internal failure returns a clean generic message")
except ValueError:
    print("Test 21 failed: Internal failure returns a clean generic message (crashed instead)")
finally:
    signup_module.wrap_private_key = original_wrap_private_key

record = users["nada123"]

recovered_ed25519_seed = unwrap_private_key(
    record.encrypted_ed25519_seed,
    record.ed25519_nonce,
    record.ed25519_authentication_tag,
    "correctpassword",
    record.salt,
    record.iterations,
    "nada123",
    "ed25519"
)

regenerated_ed25519_public_key = generate_ed25519_public_key(
    recovered_ed25519_seed
)

if regenerated_ed25519_public_key == record.ed25519_public_key:
    print("Test 22 passed: Recovered Ed25519 seed matches the stored public key")
else:
    print("Test 22 failed: Recovered Ed25519 seed matches the stored public key")

try:
    unwrap_private_key(
        record.encrypted_ed25519_seed,
        record.ed25519_nonce,
        record.ed25519_authentication_tag,
        "wrongpassword",
        record.salt,
        record.iterations,
        "nada123",
        "ed25519"
    )

    print("Test 23 failed: Wrong password opened the Ed25519 seed")

except ValueError:
    print("Test 23 passed: Wrong password cannot open the Ed25519 seed")

print("\nSign-up tests completed")