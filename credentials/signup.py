import re
import os
import sys
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from credentials.pbkdf2 import pbkdf2_hmac_sha256
from credentials.salt import generate_salt
from credentials.credentialRecord import CredentialRecord

from credentials.private_key_protection import wrap_private_key
from public_key.echd import generate_keypair  as generate_x25519_keypair
from public_key.ed25519 import generate_keypair as generate_ed25519_keypair

ITERATIONS = 2000 
KEY_LENGTH = 32
USERNAME_MIN_LENGTH = 3
USERNAME_MAX_LENGTH = 30
PASSWORD_MIN_LENGTH = 8
PASSWORD_MAX_LENGTH = 128

# We allow only letters, numbers, underscores, and dashes in usernames.
usernamePattern = re.compile(r'^[a-z0-9_-]+$')

# We used to make duplicate username checks take similar time
DUMMY_SALT  = b"\x00" * 16


def sign_up(username, password, users):

    # We check that the username and password are strings
    
    if type(username) != str:
        return False, "Unable to create account"
    if type(password) != str:
        return False, "Unable to create account"

    #We normalize the username
    username = username.strip().lower()

    if username == "":
        return False, "Unable to create account"

    #We check username length 
    if len(username) < USERNAME_MIN_LENGTH or len(username) > USERNAME_MAX_LENGTH:
        return False, "Unable to create account"

    # We check that the username only contains allowed characters
    if not usernamePattern.match(username):
        return False, "Unable to create account"

    #We check that the password is not empty.
    if password == "":
        return False, "Unable to create account"

    #We check password length
    if len(password) < PASSWORD_MIN_LENGTH or len(password) > PASSWORD_MAX_LENGTH:
        return False, "Unable to create account"

    #We check that the username is not already registered
    if username in users:
        pbkdf2_hmac_sha256(password, DUMMY_SALT , ITERATIONS, KEY_LENGTH)
        return False, "Unable to create account"

    salt = generate_salt()

    checkPassword = pbkdf2_hmac_sha256(password,salt,ITERATIONS,KEY_LENGTH)

    try:
        # We generate the user's X25519 public/private key pair.
        x25519_private_key, x25519_public_key = generate_x25519_keypair()

        # We protect X25519 private key
        x25519_nonce, encrypted_x25519_private_key, x25519_authentication_tag = wrap_private_key(
            x25519_private_key,
            password,
            salt,
            ITERATIONS,
            username,
            "x25519"
        )
        ed25519_seed = os.urandom(32)
        ed25519_public_key = generate_ed25519_keypair(ed25519_seed)

        # We protect Ed25519 signing seed separately.
        ed25519_nonce, encrypted_ed25519_seed, ed25519_authentication_tag = wrap_private_key(
            ed25519_seed,
            password,
            salt,
            ITERATIONS,
            username,
            "ed25519"
        )

    except ValueError:
        return False, "Unable to create account"

    #create credential record 
    record = CredentialRecord(
    username,
    salt,
    ITERATIONS,
    checkPassword,
    x25519_public_key,
    encrypted_x25519_private_key,
    x25519_nonce,
    x25519_authentication_tag,
    ed25519_public_key,
    encrypted_ed25519_seed,
    ed25519_nonce,
    ed25519_authentication_tag
    )
    users[username] = record
    return True, "Sign-up successful"