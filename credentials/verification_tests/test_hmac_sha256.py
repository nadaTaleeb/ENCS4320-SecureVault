# Testing our HMAC-SHA-256 implementation

from credentials.hmac_sha256 import hmac_sha256

# Test 1: Standard HMAC-SHA-256 test
# We use an official RFC 4231 test vector to verify our implementation.
key = bytes([0x0b] * 20)
message = b"Hi There"

checkHMAC = hmac_sha256(key, message).hex()

expectedHMAC = ("b0344c61d8db38535ca8afceaf0bf12b""881dc200c9833da726e9376c2e32cff7")

if checkHMAC == expectedHMAC:
    print("Test 1 passed: Standard HMAC")
else:
    print("Test 1 failed: Standard HMAC")


#check Different key and message
# We use another official RFC 4231 test vector.
key = b"Jefe"
message = b"what do ya want for nothing?"

checkHMAC = hmac_sha256(key, message).hex()

expectedHMAC = ("5bdcc146bf60754e6a042426089575c7""5a003f089d2739839dec58b964ec3843")

if checkHMAC == expectedHMAC:
    print("Test 2 passed: Different key and message")
else:
    print("Test 2 failed: Different key and message")


#check when the Key longer than the SHA-256 block size
key = bytes([0xaa] * 131)
message = b"Test Using Larger Than Block-Size Key - Hash Key First"

checkHMAC = hmac_sha256(key, message).hex()

expectedHMAC = ("60e431591ee0b67f0d8a26aacbf5b77f""8e0bc6213728c5140546040f0ee37f54")

if checkHMAC == expectedHMAC:
    print("Test 3 passed: Long key")
else:
    print("Test 3 failed: Long key")


#check the Key exactly equal to the SHA-256 block size

key = (b"nada" * 16)
message = b"mazen"

firstResult = hmac_sha256(key, message)
secondResult = hmac_sha256(key, message)

if firstResult == secondResult and len(firstResult) == 32:
    print("Test 4 passed: Key exactly 64 bytes")
else:
    print("Test 4 failed: Key exactly 64 bytes")


#check Empty key and empty message
key = b""
message = b""

firstResult = hmac_sha256(key, message)
secondResult = hmac_sha256(key, message)

if firstResult == secondResult and len(firstResult) == 32:
    print("Test 5 passed: Empty key and message")
else:
    print("Test 5 failed: Empty key and message")


#check  any string input
stringResult = hmac_sha256("nada", "mazen")
bytesResult = hmac_sha256(b"nada", b"mazen")

if stringResult == bytesResult:
    print("Test 6 passed: String input")
else:
    print("Test 6 failed: String input")


#check Different messages
firstResult = hmac_sha256(b"nada", b"nada")
secondResult = hmac_sha256(b"nada", b"mazen")

if firstResult != secondResult:
    print("Test 7 passed: Different messages")
else:
    print("Test 7 failed: Different messages")


#check Different keys
firstResult = hmac_sha256(b"nada", b"mazen")
secondResult = hmac_sha256(b"mazen", b"mazen")

if firstResult != secondResult:
    print("Test 8 passed: Different keys")
else:
    print("Test 8 failed: Different keys")


print("HMAC-SHA-256 testing completed.")