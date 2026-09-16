# Testing our SHA-256 implementation

import hashlib
from credentials.sha256 import sha256

#check Empty message
message = b""
checkHash = sha256(message).hex()

expectedHash = ( "e3b0c44298fc1c149afbf4c8996fb924""27ae41e4649b934ca495991b7852b855")

if checkHash == expectedHash:
    print("Test 1 passed:Empty message")
else:
    print("Test 1 failed:Empty message")

#check Standard message "abc"
message = b"abc"
checkHash = sha256(message).hex()

expectedHash = ("ba7816bf8f01cfea414140de5dae2223""b00361a396177a9cb410ff61f20015ad")

if checkHash == expectedHash:
    print("Test 2 passed: abc")
else:
    print("Test 2 failed: abc")


#check Compare with hashlib for different message lengths
lengths = [55, 56, 57, 63, 64, 65]

passed = True

for length in lengths:

    message = b"a" * length

    checkHash = sha256(message)
    referenceHash = hashlib.sha256(message).digest()
    if checkHash != referenceHash:
        passed = False
        print("Failed at length:", length)

if passed:
    print("Test 3 passed: Padding boundaries")
else:
    print("Test 3 failed: Padding boundaries")


#check Multiple blocks
message = b"a" * 1000

checkHash = sha256(message)
referenceHash = hashlib.sha256(message).digest()

if checkHash == referenceHash:
    print("Test 4 passed: Multiple blocks")
else:
    print("Test 4 failed: Multiple blocks")


#check  Binary data
message = bytes(range(256))

checkHash = sha256(message)
referenceHash = hashlib.sha256(message).digest()

if checkHash == referenceHash:
    print("Test 5 passed: Binary data")
else:
    print("Test 5 failed: Binary data")


#check String input
message = "nadamazen"

checkHash = sha256(message)
referenceHash = hashlib.sha256(message.encode("utf-8")).digest()

if checkHash == referenceHash:
    print("Test 6 passed: String input")
else:
    print("Test 6 failed: String input")

print("SHA-256 testing completed")