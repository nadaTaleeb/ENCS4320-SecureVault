class CredentialRecord:
    
    def __init__(self,username,salt,iterations,password_check,public_key,encrypted_private_key,nonce,authentication_tag):
        self.username = username
        self.salt = salt
        self.iterations = iterations
        self.password_check = password_check
        self.public_key = public_key
        self.encrypted_private_key = encrypted_private_key
        self.nonce = nonce
        self.authentication_tag = authentication_tag
