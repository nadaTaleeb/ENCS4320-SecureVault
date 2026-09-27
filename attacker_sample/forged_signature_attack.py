import os
import sys
import time
import requests

SERVER_URL = "http://127.0.0.1:5000"

if len(sys.argv) != 2:
    print("Usage: python forged_signature_attack.py <session_token>")
    sys.exit()

session_token = sys.argv[1]

headers = {
    "Authorization": "Bearer " + session_token
}

# We first request a valid challenge.
challenge_response = requests.post(
    SERVER_URL + "/challenge",
    headers=headers
)

if challenge_response.status_code != 201:
    print("Could not obtain challenge.")
    print(challenge_response.text)
    sys.exit()

challenge_data = challenge_response.json()

challenge = challenge_data["challenge"]
last_sequence = challenge_data["last_sequence"]

sequence_number = last_sequence + 1
timestamp = time.time()

# We create dummy document data for the forged request.
document_id = os.urandom(16)
revision_id = os.urandom(16)
protected_document = os.urandom(64)

# The attacker cannot produce the legitimate user's Ed25519 signature.
# We therefore send a forged random 64-byte signature.
forged_signature = os.urandom(64)

request_data = {
    "challenge": challenge,
    "sequence_number": sequence_number,
    "timestamp": timestamp,
    "document_id": document_id.hex(),
    "revision_id": revision_id.hex(),
    "protected_document": protected_document.hex(),
    "signature": forged_signature.hex()
}

print("Sending document with a forged Ed25519 signature...")

response = requests.post(
    SERVER_URL + "/documents",
    json=request_data,
    headers=headers
)

print("\nServer status:", response.status_code)

try:
    reply = response.json()
    print("Server response:", reply)
except ValueError:
    print("Server response:", response.text)

if response.status_code == 401:
    try:
        if response.json().get("error") == "Invalid signature":
            print("\nForged signature attack rejected successfully.")
    except ValueError:
        pass