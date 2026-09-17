# Testing our PBKDF2-HMAC-SHA-256 implementation

from credentials.pbkdf2 import pbkdf2_hmac_sha256

#test ne iteration
#we use a known PBKDF2-HMAC-SHA-256 test value to check PBKDF2 calculation when only U1 is used
password = b"password"
salt = b"salt"
iterations = 1
key_length = 32

checkKey = pbkdf2_hmac_sha256(password, salt, iterations, key_length).hex()

expectedKey = "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"

if checkKey == expectedKey:
    print("Test 1 passed: One iteration")
else:
    print("Test 1 failed: One iteration")


#check two iterations checks that the next U value is calculated correctly
password = b"password"
salt = b"salt"
iterations = 2
key_length = 32

checkKey = pbkdf2_hmac_sha256(password, salt, iterations, key_length).hex()
expectedKey = "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"

if checkKey == expectedKey:
    print("Test 2 passed: Two iterations")
else:
    print("Test 2 failed: Two iterations")


#check any iterations
password = b"password"
salt = b"salt"
iterations = 4096
key_length = 32

checkKey = pbkdf2_hmac_sha256(password, salt, iterations, key_length).hex()
expectedKey = "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"

if checkKey == expectedKey:
    print("Test 3 passed: Multiple iterations")
else:
    print("Test 3 failed: Multiple iterations")


#check when Key length shorter than one HMAC-SHA-256 block
password = b"password"
salt = b"salt"
iterations = 2
key_length = 16

checkKey = pbkdf2_hmac_sha256(password, salt, iterations, key_length).hex()
expectedKey = "ae4d0c95af6b46d32d0adff928f06dd0"

if checkKey == expectedKey and len(bytes.fromhex(checkKey)) == 16:
    print("Test 4 passed: Key length shorter than 32 bytes")
else:
    print("Test 4 failed: Key length shorter than 32 bytes")


#check when Key length longer than one HMAC-SHA-256 block
password = b"password"
salt = b"salt"
iterations = 2
key_length = 40

checkKey = pbkdf2_hmac_sha256(password, salt, iterations, key_length).hex()
expectedKey = ("ae4d0c95af6b46d32d0adff928f06dd0""2a303f8ef3c251dfd6e2d85a95474c43""830651afcb5c862f")

if checkKey == expectedKey:
    print("Test 5 passed: Key length longer than 32 bytes")
else:
    print("Test 5 failed: Key length longer than 32 bytes")


#check Test any string input
stringResult = pbkdf2_hmac_sha256("nada", "mazen", 2, 32)
bytesResult = pbkdf2_hmac_sha256(b"nada", b"mazen", 2, 32)

if stringResult == bytesResult:
    print("Test 6 passed: String input")
else:
    print("Test 6 failed: String input")


#check  Empty password
#still returns a derived key with the requested length
result = pbkdf2_hmac_sha256(b"", b"mazen", 2, 32)

if len(result) == 32:
    print("Test 7 passed: Empty password")
else:
    print("Test 7 failed: Empty password")


#check Empty salt
# SecureVault will use a random 16-byte salt in normal operation.
result = pbkdf2_hmac_sha256(b"nada", b"", 2, 32)

if len(result) == 32:
    print("Test 8 passed: Empty salt")
else:
    print("Test 8 failed: Empty salt")


#check Invalid number of iterations
try:
    pbkdf2_hmac_sha256(b"nada", b"mazen", 0, 32)
    print("Test 9 failed: Invalid iterations")

except ValueError:
    print("Test 9 passed: Invalid iterations")


#check Invalid key length
# The requested derived key length must be greater than zero.
try:
    pbkdf2_hmac_sha256(b"nada", b"mazen", 2, 0)
    print("Test 10 failed: Invalid key length")

except ValueError:
    print("Test 10 passed: Invalid key length")


#check when same inputs produce the same derived key
firstResult = pbkdf2_hmac_sha256(b"nada", b"mazen", 2, 32)
secondResult = pbkdf2_hmac_sha256(b"nada", b"mazen", 2, 32)

if firstResult == secondResult:
    print("Test 11 passed: Same inputs produce the same key")
else:
    print("Test 11 failed: Same inputs produce the same key")


#Different salts
firstResult = pbkdf2_hmac_sha256(b"nada", b"mazen", 2, 32)
secondResult = pbkdf2_hmac_sha256(b"nada", b"nada", 2, 32)

if firstResult != secondResult:
    print("Test 12 passed: Different salts produce different keys")
else:
    print("Test 12 failed: Different salts produce different keys")

print("PBKDF2-HMAC-SHA-256 testing completed")