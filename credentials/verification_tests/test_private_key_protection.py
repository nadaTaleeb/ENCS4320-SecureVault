from credentials.private_key_protection import (
    derive_private_key_protection_key,
    wrap_private_key,
    unwrap_private_key,
    rewrap_private_key
)
from credentials.pbkdf2 import pbkdf2_hmac_sha256
from credentials.salt import generate_salt


TEST_ITERATIONS = 2000
KEY_LENGTH = 32

def run_tests():

    passed = 0
    failed = 0

    username = "nada"
    password = "SecurePassword123"
    wrong_password = "WrongPassword123"
    # We use a fixed 32-byte private key for testing.
    private_key = bytes(range(32))

    salt = generate_salt()
    protection_key = derive_private_key_protection_key(password,salt,TEST_ITERATIONS ,"x25519")

    if len(protection_key) == 16:
        print("Test 1 passed: Protection key is 16 bytes")
        passed += 1
    else:
        print("Test 1 failed: Protection key length is incorrect")
        failed += 1

    nonce, encrypted_private_key, authentication_tag = wrap_private_key(private_key,password,salt,TEST_ITERATIONS,username , "x25519")

    if encrypted_private_key != private_key:
        print("Test 2 passed: Private key is encrypted")
        passed += 1
    else:
        print("Test 2 failed: Private key was not encrypted")
        failed += 1

    if len(nonce) == 12:
        print("Test 3 passed: Nonce is 12 bytes")
        passed += 1
    else:
        print("Test 3 failed: Nonce length is incorrect")
        failed += 1

    recovered_private_key = unwrap_private_key( encrypted_private_key, nonce, authentication_tag, password, salt, TEST_ITERATIONS, username ,"x25519")

    if recovered_private_key == private_key:
        print("Test 4 passed: Correct password recovered the private key")
        passed += 1
    else:
        print("Test 4 failed: Recovered private key is incorrect")
        failed += 1

    try:
        unwrap_private_key( encrypted_private_key, nonce, authentication_tag, wrong_password, salt, TEST_ITERATIONS, username , "x25519")
        print("Test 5 failed: Wrong password was accepted")
        failed += 1

    except ValueError:
        print("Test 5 passed: Wrong password was rejected")
        passed += 1
    tampered_ciphertext = bytearray(encrypted_private_key)
    tampered_ciphertext[0] = tampered_ciphertext[0] ^ 1
    tampered_ciphertext = bytes(tampered_ciphertext)

    try:
        unwrap_private_key(tampered_ciphertext, nonce, authentication_tag, password, salt, TEST_ITERATIONS, username , "x25519")
        print("Test 6 failed: Tampered ciphertext was accepted")
        failed += 1

    except ValueError:
        print("Test 6 passed: Tampered ciphertext was rejected")
        passed += 1

    tampered_tag = bytearray(authentication_tag)
    tampered_tag[0] = tampered_tag[0] ^ 1
    tampered_tag = bytes(tampered_tag)

    try:
        unwrap_private_key(encrypted_private_key,nonce,tampered_tag,password,salt,TEST_ITERATIONS,username , "x25519")
        print("Test 7 failed: Tampered authentication tag was accepted")
        failed += 1

    except ValueError:
        print("Test 7 passed: Tampered authentication tag was rejected")
        passed += 1

    try:
        unwrap_private_key(encrypted_private_key,nonce,authentication_tag,password,salt,TEST_ITERATIONS,"another_user" , "x25519")
        print("Test 8 failed: Wrong username was accepted")
        failed += 1

    except ValueError:
        print("Test 8 passed: Wrong username was rejected")
        passed += 1
    nonce2, encrypted_private_key2, authentication_tag2 = wrap_private_key(private_key,password,salt,TEST_ITERATIONS,username , "x25519")

    if nonce2 != nonce:
        print("Test 9 passed: Fresh nonce was generated")
        passed += 1
    else:
        print("Test 9 failed: Nonce was reused")
        failed += 1

    recovered_private_key2 = unwrap_private_key(encrypted_private_key2,nonce2,authentication_tag2,password,salt,TEST_ITERATIONS,username , "x25519")

    if recovered_private_key2 == private_key:
        print("Test 10 passed: Second wrapped key decrypted correctly")
        passed += 1
    else:
        print("Test 10 failed: Second wrapped key did not decrypt correctly")
        failed += 1

    password_check = pbkdf2_hmac_sha256(password,salt,TEST_ITERATIONS,KEY_LENGTH)

    if protection_key != password_check[:16]:
        print("Test 11 passed: Private-key protection is separated from password check")
        passed += 1
    else:
        print("Test 11 failed: Key separation failed")
        failed += 1
    new_password = "NewSecurePassword456"
    new_salt = generate_salt()

    new_nonce, new_encrypted_private_key, new_authentication_tag = rewrap_private_key(encrypted_private_key,nonce,authentication_tag,password,
        new_password,
        salt,
        new_salt,
        TEST_ITERATIONS,
        username , "x25519"
    )

    rewrapped_private_key = unwrap_private_key(new_encrypted_private_key,new_nonce,new_authentication_tag,new_password,
        new_salt,TEST_ITERATIONS,username , "x25519" )

    if rewrapped_private_key == private_key:
        print("Test 12 passed: Rewrap preserved the same private key")
        passed += 1
    else:
        print("Test 12 failed: Rewrap changed the private key")
        failed += 1
    try:
        unwrap_private_key(new_encrypted_private_key,new_nonce,new_authentication_tag,password,salt,TEST_ITERATIONS,username,"x25519" )

        print("Test 13 failed: Old password opened the new wrapped key")
        failed += 1

    except ValueError:
        print("Test 13 passed: Old password cannot open the new wrapped key")
        passed += 1
    try:
        unwrap_private_key(new_encrypted_private_key,new_nonce,new_authentication_tag,new_password,salt,TEST_ITERATIONS,username , "x25519")

        print("Test 14 failed: New password with old salt was accepted")
        failed += 1

    except ValueError:
        print("Test 14 passed: New password with old salt was rejected")
        passed += 1
    try:
        unwrap_private_key(new_encrypted_private_key,new_nonce,new_authentication_tag, password,new_salt,TEST_ITERATIONS,username , "x25519")

        print("Test 15 failed: Old password with new salt was accepted")
        failed += 1

    except ValueError:
        print("Test 15 passed: Old password with new salt was rejected")
        passed += 1

    if new_nonce != nonce:
        print("Test 16 passed: Rewrap generated a fresh nonce")
        passed += 1
    else:
        print("Test 16 failed: Rewrap reused the old nonce")
        failed += 1
    try:
        wrap_private_key(b"short key",password,salt,TEST_ITERATIONS,  username , "x25519")
        print("Test 17 failed: Invalid private-key length was accepted")
        failed += 1

    except ValueError:
        print("Test 17 passed: Invalid private-key length was rejected")
        passed += 1
    try:
        unwrap_private_key(encrypted_private_key,b"short",authentication_tag,password,salt,TEST_ITERATIONS,username , "x25519")
        print("Test 18 failed: Invalid nonce length was accepted")
        failed += 1

    except ValueError:
        print("Test 18 passed: Invalid nonce length was rejected")
        passed += 1
    try:
        wrap_private_key(private_key, password,salt, 0, username ,"x25519")

        print("Test 19 failed: Invalid iteration count was accepted")
        failed += 1

    except ValueError:
        print("Test 19 passed: Invalid iteration count was rejected")
        passed += 1
    try:
        wrap_private_key(private_key,password,salt,TEST_ITERATIONS,"" , "x25519")

        print("Test 20 failed: Empty username was accepted")
        failed += 1

    except ValueError:
        print("Test 20 passed: Empty username was rejected")
        passed += 1

    # We test protection of an Ed25519 seed
    ed25519_seed = bytes(range(32))

    ed25519_nonce, encrypted_ed25519_seed, ed25519_tag = wrap_private_key(
        ed25519_seed,
        password,
        salt,
        TEST_ITERATIONS,
        username,
        "ed25519"
    )

    recovered_ed25519_seed = unwrap_private_key(
        encrypted_ed25519_seed,
        ed25519_nonce,
        ed25519_tag,
        password,
        salt,
        TEST_ITERATIONS,
        username,
        "ed25519"
    )

    if recovered_ed25519_seed == ed25519_seed:
        print("Test 21 passed: Ed25519 seed was protected and recovered correctly")
        passed += 1
    else:
        print("Test 21 failed: Ed25519 seed was not recovered correctly")
        failed += 1


    # We check that X25519 and Ed25519 use different protection keys
    x25519_protection_key = derive_private_key_protection_key(
        password,
        salt,
        TEST_ITERATIONS,
        "x25519"
    )

    ed25519_protection_key = derive_private_key_protection_key(
        password,
        salt,
        TEST_ITERATIONS,
        "ed25519"
    )

    if x25519_protection_key != ed25519_protection_key:
        print("Test 22 passed: X25519 and Ed25519 use separate protection keys")
        passed += 1
    else:
        print("Test 22 failed: X25519 and Ed25519 protection keys are equal")
        failed += 1


    # We check that an invalid key type is rejected.
    try:
        derive_private_key_protection_key(
            password,
            salt,
            TEST_ITERATIONS,
            "invalid"
        )

        print("Test 23 failed: Invalid key type was accepted")
        failed += 1

    except ValueError:
        print("Test 23 passed: Invalid key type was rejected")
        passed += 1

    print()
    print("Private-Key Protection Tests\n")
    print("Passed:", passed)
    print("Failed:", failed)
    print("Total:", passed + failed)

    if failed == 0:
        print("All private-key protection tests passed.")
    else:
        print("Some private-key protection tests failed.")


if __name__ == "__main__":
    run_tests()