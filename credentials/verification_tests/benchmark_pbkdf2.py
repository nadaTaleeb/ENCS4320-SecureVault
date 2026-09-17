import time
from credentials.pbkdf2 import pbkdf2_hmac_sha256

password = b"nada"
# We use a 16-byte salt, which is the salt size
# selected for SecureVault.
salt = b"0123456789abcdef"

key_length = 32
# We start with different iteration counts.
iteration_values = [1000, 1500, 2000, 2500, 3000]
for iterations in iteration_values:
    total_time = 0
    for i in range(3):
        start_time = time.time()
        pbkdf2_hmac_sha256(password,salt,iterations,key_length)
        end_time = time.time()
        execution_time = end_time - start_time
        total_time = total_time + execution_time

    average_time = total_time / 3
    print("Iterations:", iterations)
    print("Average execution time:", average_time, "seconds")
    print("\n")