from credentials.signup import sign_up
from credentials.login import login
from credentials.change_password import change_password
from credentials.pbkdf2 import pbkdf2_hmac_sha256
from credentials.private_key_protection import unwrap_private_key
from public_key.Curve25519 import x25519

users = {}

old_password = "oldpassword123"
new_password = "newpassword456"
username = "nada123"

# We first create a real account using the normal sign-up flow.
success, message = sign_up(username, old_password, users)

if success == True:
    print("User created successfully")
else:
    print(" User could not be created")


record = users[username]
# We save the original values before changing the password
old_salt = record.salt
old_password_check = record.password_check
old_nonce = record.nonce
old_encrypted_private_key = record.encrypted_private_key
old_authentication_tag = record.authentication_tag
old_public_key = record.public_key


# We recover the original private key before changing the password.
original_private_key = unwrap_private_key(record.encrypted_private_key,record.nonce,record.authentication_tag,
    old_password,record.salt,record.iterations,record.username)


#Correct old password changes the password successfully
success, message = change_password(record,old_password,new_password)

if success == True and message == "Password changed successfully":
    print("Test 1 passed: Password changed successfully")
else:
    print("Test 1 failed: Password change failed")


#fresh salt is generated
if record.salt != old_salt and len(record.salt) == 16:
    print("Test 2 passed: Fresh 16-byte salt generated")
else:
    print("Test 2 failed: Fresh salt was not generated")


expected_password_check = pbkdf2_hmac_sha256(new_password,record.salt,record.iterations,32)

if record.password_check == expected_password_check:
    print("Test 3 passed: New password check matches PBKDF2 result")
else:
    print("Test 3 failed: New password check does not match PBKDF2 result")


if record.password_check != old_password_check:
    print("Test 4 passed: Password check changed")
else:
    print("Test 4 failed: Password check did not change")


success, message = login( username, new_password, users)

if success == True and message == "Login successful":
    print("Test 5 passed: New password can log in")
else:
    print("Test 5 failed: New password cannot log in")


from credentials.login import login_attempts

login_attempts.clear()

success, message = login(username,old_password,users)

if success == False and message == "Invalid username or password":
    print("Test 6 passed: Old password cannot log in")
else:
    print("Test 6 failed: Old password can still log in")


# Clear rate-limit state before the remaining tests.
login_attempts.clear()
try:
    recovered_private_key = unwrap_private_key(
        record.encrypted_private_key,
        record.nonce,
        record.authentication_tag,
        new_password,
        record.salt,
        record.iterations,
        record.username
    )

    if recovered_private_key == original_private_key:
        print("Test 7 passed: Same private key recovered with new password")
    else:
        print("Test 7 failed: Recovered private key changed")

except ValueError:
    print("Test 7 failed: New password could not unwrap private key")

try:
    recovered_private_key = unwrap_private_key(
        record.encrypted_private_key,
        record.nonce,
        record.authentication_tag,
        new_password,
        record.salt,
        record.iterations,
        record.username
    )

    base_point = (9).to_bytes(32, "little")

    regenerated_public_key = x25519( recovered_private_key, base_point)

    if regenerated_public_key == record.public_key:
        print("Test 8 passed: Private key still matches public key")
    else:
        print("Test 8 failed: Private key does not match public key")

except ValueError:
    print("Test 8 failed: Private key could not be recovered")

if record.public_key == old_public_key:
    print("Test 9 passed: Public key remained unchanged")
else:
    print("Test 9 failed: Public key changed")

if record.nonce != old_nonce and len(record.nonce) == 12:
    print("Test 10 passed: Fresh nonce used for rewrapping")
else:
    print("Test 10 failed: Fresh nonce was not used")

if record.encrypted_private_key != old_encrypted_private_key:
    print("Test 11 passed: Encrypted private key changed after rewrapping")
else:
    print("Test 11 failed: Encrypted private key did not change")


try:
    unwrap_private_key(
        record.encrypted_private_key,
        record.nonce,
        record.authentication_tag,
        old_password,
        old_salt,
        record.iterations,
        record.username
    )

    print("Test 12 failed: Old password and old salt opened new wrapped key")

except ValueError:
    print("Test 12 passed: Old password and old salt rejected")


try:
    unwrap_private_key(
        record.encrypted_private_key,
        record.nonce,
        record.authentication_tag,
        new_password,
        old_salt,
        record.iterations,
        record.username
    )

    print("Test 13 failed: New password with old salt opened wrapped key")

except ValueError:
    print("Test 13 passed: New password with old salt rejected")

try:
    unwrap_private_key(
        record.encrypted_private_key,
        record.nonce,
        record.authentication_tag,
        old_password,
        record.salt,
        record.iterations,
        record.username
    )

    print("Test 14 failed: Old password with new salt opened wrapped key")

except ValueError:
    print("Test 14 passed: Old password with new salt rejected")


# Test 15: Wrong old password cannot change the password
users2 = {}

sign_up("noura123","correctpassword",users2)
record2 = users2["noura123"]

success, message = change_password(record2,"wrongpassword","anotherpassword")

if success == False and message == "Unable to change password":
    print("Test 15 passed: Wrong old password rejected")
else:
    print("Test 15 failed: Wrong old password accepted")

success, message = change_password(record2,"correctpassword","short")

if success == False and message == "Unable to change password":
    print("Test 16 passed: Short new password rejected")
else:
    print("Test 16 failed: Short new password accepted")


long_password = "a" * 129

success, message = change_password(record2,"correctpassword",long_password)
if success == False and message == "Unable to change password":
    print("Test 17 passed: Long new password rejected")
else:
    print("Test 17 failed: Long new password accepted")

success, message = change_password(record2,12345678,"anotherpassword")

if success == False and message == "Unable to change password":
    print("Test 18 passed: Non-string old password rejected")
else:
    print("Test 18 failed: Non-string old password accepted")


success, message = change_password(
    record2,
    "correctpassword",
    12345678
)

if success == False and message == "Unable to change password":
    print("Test 19 passed: Non-string new password rejected")
else:
    print("Test 19 failed: Non-string new password accepted")


# Test 20: Failed rewrap does not partially modify the credential record
import credentials.change_password as change_password_module

users3 = {}

sign_up(
    "hala123",
    "correctpassword",
    users3
)

record3 = users3["hala123"]

saved_salt = record3.salt
saved_password_check = record3.password_check
saved_nonce = record3.nonce
saved_encrypted_private_key = record3.encrypted_private_key
saved_authentication_tag = record3.authentication_tag


def broken_rewrap_private_key(*args, **kwargs):
    raise ValueError("simulated rewrap failure")


original_rewrap_private_key = change_password_module.rewrap_private_key
change_password_module.rewrap_private_key = broken_rewrap_private_key

try:
    success, message = change_password( record3, "correctpassword", "newpassword123")

    unchanged = (
        record3.salt == saved_salt
        and record3.password_check == saved_password_check
        and record3.nonce == saved_nonce
        and record3.encrypted_private_key == saved_encrypted_private_key
        and record3.authentication_tag == saved_authentication_tag
    )

    if (success == False and message == "Unable to change password" and unchanged):
        print("Test 20 passed: Failed rewrap leaves record unchanged")
    else:
        print("Test 20 failed: Failed rewrap modified the record")

finally:
    change_password_module.rewrap_private_key = original_rewrap_private_key

print("\nChange-password tests completed.")