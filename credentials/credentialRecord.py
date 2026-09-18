class CredentialRecord:
    
    def __init__(self,username,salt,iterations,password_check):
        self.username = username
        self.salt = salt
        self.iterations = iterations
        self.password_check = password_check