import time

from credentials.signup import sign_up
from credentials.login import login, constant_time_compare, login_attempts
print("Testing Login\n")

users = {}

# We create a user for the login tests
sign_up("nada123", "nada2467512", users)

#Correct login
success, message = login("nada123", "nada2467512", users)

if success == True and message == "Login successful":
    print("Test 1 passed: Correct login")
else:
    print("Test 1 failed: Correct login")


#Wrong password
success, message = login("nada123", "wrongpassword", users)

if success == False and message == "Invalid username or password":
    print("Test 2 passed: Wrong password rejected")
else:
    print("Test 2 failed: Wrong password rejected")


# We clear the rate-limit state before the next test
login_attempts.clear()


#Non-existent username
success, message = login("missinguser", "mypassword123", users)

if success == False and message == "Invalid username or password":
    print("Test 3 passed: Non-existent username rejected")
else:
    print("Test 3 failed: Non-existent username rejected")


login_attempts.clear()


#Wrong password and missing user give the same message
success1, message1 = login("nada123", "wrongpassword", users)

login_attempts.clear()

success2, message2 = login("missinguser", "wrongpassword", users)

if success1 == False and success2 == False and message1 == message2:
    print("Test 4 passed: Same failure response")
else:
    print("Test 4 failed: Failure responses are different")


login_attempts.clear()


# Username normalization
success, message = login("  NADA123  ", "nada2467512", users)

if success == True and message == "Login successful":
    print("Test 5 passed: Username normalization")
else:
    print("Test 5 failed: Username normalization")


#Non-string username
success, message = login(123, "mypassword123", users)

if success == False and message == "Invalid username or password":
    print("Test 6 passed: Non-string username rejected")
else:
    print("Test 6 failed: Non-string username rejected")


#Non-string password
success, message = login("nada123", 12345678, users)

if success == False and message == "Invalid username or password":
    print("Test 7 passed: Non-string password rejected")
else:
    print("Test 7 failed: Non-string password rejected")


#Password longer than maximum length
long_password = "a" * 129

success, message = login("nada123", long_password, users)

if success == False and message == "Invalid username or password":
    print("Test 8 passed: Long password rejected")
else:
    print("Test 8 failed: Long password rejected")


#Constant-time comparison with equal values
value1 = bytes([1, 2, 3, 4])
value2 = bytes([1, 2, 3, 4])

if constant_time_compare(value1, value2) == True:
    print("Test 9 passed: Equal values accepted")
else:
    print("Test 9 failed: Equal values should be accepted")


#Constant-time comparison with different values
value1 = bytes([1, 2, 3, 4])
value2 = bytes([1, 2, 3, 5])

if constant_time_compare(value1, value2) == False:
    print("Test 10 passed: Different values rejected")
else:
    print("Test 10 failed: Different values should be rejected")


#Constant-time comparison with different lengths
value1 = bytes([1, 2, 3, 4])
value2 = bytes([1, 2, 3])

if constant_time_compare(value1, value2) == False:
    print("Test 11 passed: Different lengths rejected")
else:
    print("Test 11 failed: Different lengths should be rejected")


#Failed login creates rate-limit state
login_attempts.clear()

login("nada123", "wrongpassword", users)

if "nada123" in login_attempts:
    if login_attempts["nada123"]["count"] == 1:
        print("Test 12 passed: Failed attempt recorded")
    else:
        print("Test 12 failed: Wrong failed-attempt count")
else:
    print("Test 12 failed: Failed attempt was not recorded")


#Immediate second attempt is rate limited
success, message = login("nada123", "nada2467512", users)

if success == False and message == "Invalid username or password":
    print("Test 13 passed: Immediate attempt rate limited")
else:
    print("Test 13 failed: Rate limiting did not work")


#Login works after waiting
time.sleep(1.1)

success, message = login("nada123", "nada2467512", users)

if success == True and message == "Login successful":
    print("Test 14 passed: Login allowed after waiting")
else:
    print("Test 14 failed: Login should be allowed after waiting")


# Successful login clears previous failures
if "nada123" not in login_attempts:
    print("Test 15 passed: Successful login cleared failed attempts")
else:
    print("Test 15 failed: Failed attempts were not cleared")


#Missing usernames also use rate limiting
login_attempts.clear()

login("fakeuser", "wrongpassword", users)

if "fakeuser" in login_attempts:
    if login_attempts["fakeuser"]["count"] == 1:
        print("Test 16 passed: Missing username is also rate limited")
    else:
        print("Test 16 failed: Wrong count for missing username")
else:
    print("Test 16 failed: Missing username was not rate limited")


#Compare timing of wrong password and missing username
login_attempts.clear()

wrong_total = 0
missing_total = 0
runs = 3

for i in range(runs):

    login_attempts.clear()

    start = time.time()
    login("nada123", "wrongpassword", users)
    end = time.time()

    wrong_total = wrong_total + (end - start)

    login_attempts.clear()

    start = time.time()
    login("anotherfakeuser", "wrongpassword", users)
    end = time.time()

    missing_total = missing_total + (end - start)


wrong_average = wrong_total / runs
missing_average = missing_total / runs

print("\nTiming test:")
print("Wrong password average:", wrong_average, "seconds")
print("Non-existent user average:", missing_average, "seconds")

difference = abs(wrong_average - missing_average)

if difference < 0.5:
    print("Test 17 passed: Login times are comparable")
else:
    print("Test 17 failed: Login times are too different")


login_attempts.clear()
print("\nLogin tests completed.")