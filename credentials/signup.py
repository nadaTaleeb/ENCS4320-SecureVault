import re

from credentials.pbkdf2 import pbkdf2_hmac_sha256
from credentials.salt import generate_salt
from credentials.credentialRecord import CredentialRecord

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

    # UPDATE HERE: PRIVATE-KEY PROTECTION
    # After the public/private key pair is generated, we will protect
    # the user's private key using separate password-derived key material.
    # We will not use checkPassword directly as the private-key
    # protection key.

    #create credential record 
    record = CredentialRecord(username,salt,ITERATIONS,checkPassword)
    users[username] = record

    return True, "Sign-up successful"