from credentials.pbkdf2 import pbkdf2_hmac_sha256
from credentials.hmac_sha256 import hmac_sha256
from document_security.GCM import gcm_encrypt, gcm_decrypt, generate_nonce


MASTER_KEY_LENGTH = 32
AES_KEY_LENGTH = 16
PRIVATE_KEY_LABEL = b"SecureVault private key protection"
X25519_LABEL = b"X25519"
ED25519_LABEL = b"Ed25519"

def get_key_label(key_type):

    if key_type == "x25519":
        return X25519_LABEL

    if key_type == "ed25519":
        return ED25519_LABEL

    raise ValueError("Invalid private key type")

def derive_private_key_protection_key(password, salt, iterations , key_type):

    # We convert the salt to bytes if needed.
    if type(salt) == str:
        salt = salt.encode("utf-8")

    key_label = get_key_label(key_type)

    # We derive master material using a separate PBKDF2 salt.
    master_key = pbkdf2_hmac_sha256( password, salt + PRIVATE_KEY_LABEL, iterations, MASTER_KEY_LENGTH)

    # We derive material specifically for private-key protection.
    protection_material = hmac_sha256( master_key, PRIVATE_KEY_LABEL  + b"|" + key_label)
    protection_key = protection_material[:AES_KEY_LENGTH]
    return protection_key


def build_private_key_aad(username , key_type):

    # We check that the username is a string
    if type(username) != str:
        raise ValueError("Username must be a string")

    # We normalize the username
    username = username.strip().lower()

    if username == "":
        raise ValueError("Username must not be empty")

    key_label = get_key_label(key_type)
    aad = (b"SecureVault private key|"+ key_label+ b"|"+ username.encode("utf-8"))

    return aad


def wrap_private_key(private_key,password,salt,iterations,username , key_type):


    if type(private_key) != bytes:
        raise ValueError("Private key must be bytes")

    # X25519 private keys must contain exactly 32 bytes
    if len(private_key) != 32:
        raise ValueError("Private key must contain exactly 32 bytes")

    if type(password) != str:
        raise ValueError("Password must be a string")

    # We check that the salt is bytes or a string.
    if type(salt) != bytes and type(salt) != str:
        raise ValueError("Salt must be bytes or a string")

    # We check that the iteration count is valid.
    if type(iterations) != int:
        raise ValueError("Iterations must be an integer")

    if iterations < 1:
        raise ValueError("Iterations must be at least 1")

    # We derive the AES-128 key used to protect the private key
    protection_key = derive_private_key_protection_key(password,salt,iterations , key_type)

    nonce = generate_nonce()

    aad = build_private_key_aad(username , key_type)

    # We encrypt and authenticate the private key using AES-128-GCM.
    encrypted_private_key, authentication_tag = gcm_encrypt(key=protection_key,nonce=nonce,plaintext=private_key,aad=aad)

    return nonce, encrypted_private_key, authentication_tag


def unwrap_private_key(encrypted_private_key,nonce,authentication_tag,password,salt,iterations,username , key_type):

    if type(encrypted_private_key) != bytes:
        raise ValueError("Encrypted private key must be bytes")

    if type(nonce) != bytes:
        raise ValueError("Nonce must be bytes")

    # AES-GCM uses a 12-byte nonce in our implementation
    if len(nonce) != 12:
        raise ValueError("Nonce must contain exactly 12 bytes")

    if type(authentication_tag) != bytes:
        raise ValueError("Authentication tag must be bytes")

    if type(password) != str:
        raise ValueError("Password must be a string")

    # We check that the salt is bytes or a string.
    if type(salt) != bytes and type(salt) != str:
        raise ValueError("Salt must be bytes or a string")

    # We check that the iteration count is valid.
    if type(iterations) != int:
        raise ValueError("Iterations must be an integer")

    if iterations < 1:
        raise ValueError("Iterations must be at least 1")

    # We derive the same AES-128 key from the password.
    protection_key = derive_private_key_protection_key( password, salt, iterations ,key_type)
    aad = build_private_key_aad(username , key_type)

    # We decrypt and authenticate the private key.
    private_key = gcm_decrypt(key=protection_key,nonce=nonce,ciphertext=encrypted_private_key,authentication_tag=authentication_tag,aad=aad)

    return private_key


def rewrap_private_key( encrypted_private_key, nonce, authentication_tag, old_password, new_password, old_salt, new_salt, iterations,username ,key_type):

    if type(old_password) != str:
        raise ValueError("Old password must be a string")

    if type(new_password) != str:
        raise ValueError("New password must be a string")

    # We recover the private key using the old password and old salt
    private_key = unwrap_private_key(encrypted_private_key,nonce,authentication_tag,old_password,old_salt,iterations,username , key_type)

    #protect same private key using the new password and new salt
    new_nonce, new_encrypted_private_key, new_authentication_tag = wrap_private_key(private_key,new_password,new_salt,iterations,username , key_type)

    return new_nonce, new_encrypted_private_key, new_authentication_tag