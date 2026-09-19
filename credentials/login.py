import time
from credentials.pbkdf2 import pbkdf2_hmac_sha256


KEY_LENGTH = 32
DUMMY_SALT = b"\x00" * 16
DUMMY_ITERATIONS = 2000
PASSWORD_MAX_LENGTH = 128

# Maximum delay between login attempts
MAX_DELAY = 8

#We store failed attempts for each username
login_attempts = {}


#We compare all bytes without stopping at the first difference
def constant_time_compare(value1, value2):
    if len(value1) != len(value2):
        return False
    result = 0

    for i in range(len(value1)):
        result = result | (value1[i] ^ value2[i])
    return result == 0


# We check if the user must wait before trying again
def must_wait(username):

    if username not in login_attempts:
        return False
    next_allowed_time = login_attempts[username]["next_allowed_time"]

    if time.time() < next_allowed_time:
        return True
    return False


# We record a failed login attempt
def record_failure(username):

    if username not in login_attempts:
        login_attempts[username] = { "count": 0, "next_allowed_time": 0 }
    login_attempts[username]["count"] += 1
    count = login_attempts[username]["count"]

    #increase the delay after each failed attempt
    delay = 2 ** (count - 1)

    if delay > MAX_DELAY:
        delay = MAX_DELAY

    login_attempts[username]["next_allowed_time"] = time.time() + delay


#clear failed attempts after a successful login
def record_success(username):

    if username in login_attempts:
        del login_attempts[username]


def login(username, password, users):

    # We check that the username and password are strings
    if type(username) != str:
        return False, "Invalid username or password"

    if type(password) != str:
        return False, "Invalid username or password"

    # We normalize the username
    username = username.strip().lower()

    # We check the maximum password length
    if len(password) > PASSWORD_MAX_LENGTH:
        return False, "Invalid username or password"

    # We check if another attempt is allowed yet
    if must_wait(username):
        return False, "Invalid username or password"

    # The username exists
    if username in users:

        record = users[username]

        checkPassword = pbkdf2_hmac_sha256(password,record.salt,record.iterations,KEY_LENGTH)

        # We compare the password checks
        if constant_time_compare(checkPassword, record.password_check):
            record_success(username)
            return True, "Login successful"

        record_failure(username)

        return False, "Invalid username or password"

    # The username does not exist
    else:

        # We run PBKDF2 even if the username does not exist
        pbkdf2_hmac_sha256( password, DUMMY_SALT, DUMMY_ITERATIONS, KEY_LENGTH)
        record_failure(username)

        return False, "Invalid username or password"