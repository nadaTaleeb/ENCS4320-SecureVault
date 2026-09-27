import sys

if len(sys.argv) != 2:
    print("Usage: python tamper_ciphertext.py <file_path>")
    sys.exit()

file_path = sys.argv[1]

with open(file_path, "rb") as file:
    data = bytearray(file.read())

if len(data) <= 50:
    print("File is too small to modify.")
    sys.exit()

# We flip one bit to simulate ciphertext tampering.
data[50] = data[50] ^ 1

with open(file_path, "wb") as file:
    file.write(data)

print("Ciphertext tampering completed.")