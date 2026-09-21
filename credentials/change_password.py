from credentials.pbkdf2 import pbkdf2_hmac_sha256
from credentials.salt import generate_salt
from credentials.private_key_protection import rewrap_private_key
from credentials.login import constant_time_compare

KEY_LENGTH = 32
PASSWORD_MIN_LENGTH = 8
PASSWORD_MAX_LENGTH = 128


def change_password(record, old_password, new_password):

    if type(old_password) != str:
        return False, "Unable to change password"

    if type(new_password) != str:
        return False, "Unable to change password"

    if len(new_password) < PASSWORD_MIN_LENGTH:
        return False, "Unable to change password"

    if len(new_password) > PASSWORD_MAX_LENGTH:
        return False, "Unable to change password"

    # We verify the old password.
    old_password_check = pbkdf2_hmac_sha256(old_password,record.salt,record.iterations,KEY_LENGTH)

    #We use the same constant-time comparison used in login.
    if not constant_time_compare(old_password_check,record.password_check):
        return False, "Unable to change password"

    #generate salt for the new password
    new_salt = generate_salt()
    new_password_check = pbkdf2_hmac_sha256(new_password,new_salt,record.iterations,KEY_LENGTH)

    try:
        # We rewrap the X25519 private key using the new password.
        new_x25519_nonce, new_encrypted_x25519_private_key, new_x25519_authentication_tag = (
            rewrap_private_key(
                record.encrypted_x25519_private_key,
                record.x25519_nonce,
                record.x25519_authentication_tag,
                old_password,
                new_password,
                record.salt,
                new_salt,
                record.iterations,
                record.username,
                "x25519"
            )
        )

        # We rewrap the Ed25519 signing seed using the new password.
        new_ed25519_nonce, new_encrypted_ed25519_seed, new_ed25519_authentication_tag = (
            rewrap_private_key(
                record.encrypted_ed25519_seed,
                record.ed25519_nonce,
                record.ed25519_authentication_tag,
                old_password,
                new_password,
                record.salt,
                new_salt,
                record.iterations,
                record.username,
                "ed25519"
            )
        )
    except ValueError:
        return False, "Unable to change password"

    # We update the credential record
    record.salt = new_salt
    record.password_check = new_password_check

    record.x25519_nonce = new_x25519_nonce
    record.encrypted_x25519_private_key = new_encrypted_x25519_private_key
    record.x25519_authentication_tag = new_x25519_authentication_tag

    record.ed25519_nonce = new_ed25519_nonce
    record.encrypted_ed25519_seed = new_encrypted_ed25519_seed
    record.ed25519_authentication_tag = new_ed25519_authentication_tag
    return True, "Password changed successfully"