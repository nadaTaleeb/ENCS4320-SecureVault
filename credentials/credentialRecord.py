class CredentialRecord:
    
    def __init__(
        self,
        username,
        salt,
        iterations,
        password_check,
        x25519_public_key,
        encrypted_x25519_private_key,
        x25519_nonce,
        x25519_authentication_tag,
        ed25519_public_key,
        encrypted_ed25519_seed,
        ed25519_nonce,
        ed25519_authentication_tag
    ):
        self.username = username
        self.salt = salt
        self.iterations = iterations
        self.password_check = password_check

        #X25519
        self.x25519_public_key = x25519_public_key
        self.encrypted_x25519_private_key = encrypted_x25519_private_key
        self.x25519_nonce = x25519_nonce
        self.x25519_authentication_tag = x25519_authentication_tag

        #Ed25519 
        self.ed25519_public_key = ed25519_public_key
        self.encrypted_ed25519_seed = encrypted_ed25519_seed
        self.ed25519_nonce = ed25519_nonce
        self.ed25519_authentication_tag = ed25519_authentication_tag