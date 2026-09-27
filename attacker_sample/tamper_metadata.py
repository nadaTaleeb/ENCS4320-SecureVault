import sys

if len(sys.argv) != 2:
    print("Usage: python tamper_metadata.py <file_path>")
    sys.exit()

file_path = sys.argv[1]

with open(file_path, "r") as file:
    owner = file.read()

print("Original metadata:", owner)

# We modify the owner metadata to simulate tampering.
tampered_owner = "attacker"

with open(file_path, "w") as file:
    file.write(tampered_owner)

print("Tampered metadata:", tampered_owner)
print("Metadata tampering completed.")