from credentials.signup import sign_up

print("Testing Sign-Up\n")


users = {}
success, message = sign_up("nada123", "nada2467512", users)

if success == True and message == "Sign-up successful":
    print("Test 1 passed: Successful sign-up")
else:
    print("Test 1 failed: Successful sign-up")


# Test 2: Username is normalized
users = {}

success, message = sign_up("  NADA123  ", "nada2467512", users)

if success == True and "nada123" in users:
    print("Test 2 passed: Username normalization")
else:
    print("Test 2 failed: Username normalization")


#when username shorter than minimum length
users = {}

success, message = sign_up("na", "nada2467512", users)

if success == False and message == "Unable to create account":
    print("Test 3 passed: Short username rejected")
else:
    print("Test 3 failed: Short username rejected")


#when username longer than maximum length
users = {}

long_username = "a" * 31
success, message = sign_up(long_username, "mypassword123", users)

if success == False and message == "Unable to create account":
    print("Test 4 passed: Long username rejected")
else:
    print("Test 4 failed: Long username rejected")


#when enter invalid username characters
users = {}

success, message = sign_up("nada@123", "mypassword123", users)

if success == False and message == "Unable to create account":
    print("Test 5 passed: Invalid username characters rejected")
else:
    print("Test 5 failed: Invalid username characters rejected")


#when enter empty username
users = {}

success, message = sign_up("", "mypassword123", users)

if success == False and message == "Unable to create account":
    print("Test 6 passed: Empty username rejected")
else:
    print("Test 6 failed: Empty username rejected")


# Empty password
users = {}

success, message = sign_up("nada123", "", users)

if success == False and message == "Unable to create account":
    print("Test 7 passed: Empty password rejected")
else:
    print("Test 7 failed: Empty password rejected")


#Password shorter than minimum length
users = {}

success, message = sign_up("nada123", "1234567", users)

if success == False and message == "Unable to create account":
    print("Test 8 passed: Short password rejected")
else:
    print("Test 8 failed: Short password rejected")


#Password longer than maximum length
users = {}

long_password = "a" * 129
success, message = sign_up("nada123", long_password, users)

if success == False and message == "Unable to create account":
    print("Test 9 passed: Long password rejected")
else:
    print("Test 9 failed: Long password rejected")


# Test 10: Duplicate username
users = {}

sign_up("nada123", "mypassword123", users)
success, message = sign_up("NADA123", "anotherpassword", users)

if success == False and message == "Unable to create account":
    print("Test 10 passed: Duplicate username rejected")
else:
    print("Test 10 failed: Duplicate username rejected")


# Test 11: Salt has the correct length
users = {}

sign_up("nada123", "mypassword123", users)
record = users["nada123"]

if len(record.salt) == 16:
    print("Test 11 passed: Salt length is 16 bytes")
else:
    print("Test 11 failed: Salt length is incorrect")


#Correct iteration count is stored
if record.iterations == 2000:
    print("Test 12 passed: Correct iteration count stored")
else:
    print("Test 12 failed: Incorrect iteration count stored")


#Password check has the correct length
if len(record.password_check) == 32:
    print("Test 13 passed: Password check length is 32 bytes")
else:
    print("Test 13 failed: Password check length is incorrect")


#Same password gives different stored values for different users
users = {}

sign_up("nada123", "nada2467512", users)
sign_up("noura123", "nada2467512", users)

record1 = users["nada123"]
record2 = users["noura123"]

if record1.salt != record2.salt and record1.password_check != record2.password_check:
    print("Test 14 passed: Same password gives different stored values")
else:
    print("Test 14 failed: Stored values should be different")


#Non-string username
users = {}

success, message = sign_up(123, "mypassword123", users)

if success == False and message == "Unable to create account":
    print("Test 15 passed: Non-string username rejected")
else:
    print("Test 15 failed: Non-string username rejected")


#Non-string password
users = {}

success, message = sign_up("nada123", 12345678, users)

if success == False and message == "Unable to create account":
    print("Test 16 passed: Non-string password rejected")
else:
    print("Test 16 failed: Non-string password rejected")


print("\nSign-Up tests completed.")