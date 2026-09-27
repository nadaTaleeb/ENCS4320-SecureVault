import os 
import sys
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import requests
import time
from getpass import getpass
from credentials.private_key_protection import unwrap_private_key
from public_key.Curve25519 import x25519
from public_key.echd import generate_keypair as x_keygen
from public_key.hkdf import hkdf
from public_key.key_wrapping import WRAP_KEY_LEN, WRAP_INFO, NONCE_LEN
from public_key.key_wrapping import canonical_bytes, _aad_for 
from document_security.document_crypto import gcm_encrypt, gcm_decrypt
from public_key.ed25519 import sign as ed25519_sign, verify as ed25519_verify
from document_security.constants import INITIAL_DOCUMENT_VERSION
from document_security.document_crypto import (
    generate_document_key,
    protect_document,
    open_protected_document,
)
from public_key.varification_code import varification_code
from public_key.varification_code import memory
LINE = "=" * 65
SERVER_URL = "http://127.0.0.1:5000"


# -----------------------------------------------------------------
# Banner
# -----------------------------------------------------------------
def banner(title):
    print("\n" + LINE)
    print(title.center(65))
    print(LINE)


# -----------------------------------------------------------------
# Send Request
# -----------------------------------------------------------------

def send_request(method,endpoint,json_body=None,session_token=None,headers=None,extra_headers=None):
    url = SERVER_URL + endpoint
    if headers is None:
        headers = {}

    if session_token is not None:
        headers["Authorization"] = "Bearer " + session_token

    if extra_headers is not None:             
        headers.update(extra_headers) 

    try:
        response = requests.request(method,url,json=json_body,headers=headers,timeout=60  )

    except requests.exceptions.RequestException:
        return {
            "success": False,
            "message": "Connection error"
        }

    try:
        reply = response.json()

    except ValueError:
        return {
            "success": False,
            "message": "Invalid response from server"
        }

    if 200 <= response.status_code < 300:
        reply["success"] = True

    else:
        reply["success"] = False

        if "message" not in reply:
            reply["message"] = reply.get(
                "error",
                "Request failed"
            )

    return reply


# -----------------------------------------------------------------
# Server Health Check
# -----------------------------------------------------------------

def check_server():
    reply = send_request(
        "GET",
        "/health"
    )

    if not reply.get("success", False):
        print( "Unable to connect to SecureVault server.")
        return False

    print("Connected to SecureVault server successfully.")

    return True


# -----------------------------------------------------------------
# Signup
# -----------------------------------------------------------------

def signup_menu():
    banner("1. CREATE ACCOUNT")

    username = input("Username: ")
    password = getpass("Password: ")

    reply = send_request(
        "POST",
        "/signup",
        {
            "username": username,
            "password": password,
        }
    )

    print("\n" + "-" * 65)
    print(reply.get("message","Unable to create account"))
    print("-" * 65)

    return reply.get("success",False )


# -----------------------------------------------------------------
# Login
# -----------------------------------------------------------------

def login_menu():
    banner("2. LOGIN")
    username = input("Username: ")
    password = getpass("Password: ")

    reply = send_request("POST", "/login", {
        "username": username,
        "password": password
    })

    print("\n" + "-" * 65)
    print(reply.get("message", "Invalid username or password"))
    print("-" * 65)

    if not reply.get("success", False):
        return False

    session_token = reply.get("session_token")
    if not isinstance(session_token, str):
        print("Invalid session response from server.")
        return False

    try:
        salt = bytes.fromhex(reply["salt"])
        iterations = reply["iterations"]

        x25519_private_key = unwrap_private_key(
            bytes.fromhex(reply["encrypted_x25519_private_key"]),
            bytes.fromhex(reply["x25519_nonce"]),
            bytes.fromhex(reply["x25519_authentication_tag"]),
            password, salt, iterations, username, key_type="x25519"
        )

        ed25519_seed = unwrap_private_key(
            bytes.fromhex(reply["encrypted_ed25519_seed"]),
            bytes.fromhex(reply["ed25519_nonce"]),
            bytes.fromhex(reply["ed25519_authentication_tag"]),
            password, salt, iterations, username, key_type="ed25519"
        )
    except (ValueError, KeyError) as e:
        print("DEBUG - key unlock error:", e)
        print("Could not unlock your keys -- please try logging in again.")
        return False
        

    session = {
    "username": username.strip().lower(),
    "session_token": session_token,
    "x25519_private_key": x25519_private_key,
    "ed25519_seed": ed25519_seed,
    "x25519_public_key": bytes.fromhex(reply["x25519_public_key"]),
    "ed25519_public_key": bytes.fromhex(reply["ed25519_public_key"]),
    "sequence_number": 0,
}

    logged_in_menu(session)
    return True

# -----------------------------------------------------------------
# Change Password
# -----------------------------------------------------------------

def change_password_menu(session):

    banner("5. CHANGE PASSWORD")

    old_password = getpass(
        "Current password: "
    )

    new_password = getpass(
        "New password: "
    )

    confirm_password = getpass(
        "Confirm new password: "
    )

    if new_password != confirm_password:
        print("\n" + "-" * 65)
        print("New passwords do not match.")
        print("-" * 65)
        return False

    reply = send_request(
        "POST",
        "/change_password",
        {
            "old_password": old_password,
            "new_password": new_password,
        },
        session_token=session["session_token"]

    )

    print("\n" + "-" * 65)

    print(
        reply.get(
            "message",
            "Unable to change password"
        )
    )

    print("-" * 65)

    return reply.get(
        "success",
        False
    )


# -----------------------------------------------------------------
# Challenge / Signing
# -----------------------------------------------------------------

def sign_request(session, *parts):

    session["sequence_number"] += 1
    sequence_number = session["sequence_number"]
    timestamp = time.time()

    message = b"".join(parts) + str(sequence_number).encode("utf-8") + str(timestamp).encode("utf-8")
    signature = ed25519_sign(session["ed25519_seed"], message)

    return signature, sequence_number, timestamp

def get_challenge(session):
    reply = send_request(
        "POST",
        "/challenge",
        session_token=session["session_token"]
    )

    challenge = reply.get("challenge")
    last_sequence = reply.get("last_sequence")

    if challenge is None:
        return None

    if type(last_sequence) == int:
        if last_sequence > session["sequence_number"]:
            session["sequence_number"] = last_sequence

    return challenge

# -----------------------------------------------------------------
# Upload
# -----------------------------------------------------------------

def upload_menu(session):
    banner("1. UPLOAD DOCUMENT")

    file_path = input("Path to the file to upload: ").strip()

    try:
        with open(file_path, "rb") as file:
            file_bytes = file.read()
    except OSError as error:
        print(f"Could not read file: {error}")
        return False

    document_id = os.urandom(16)
    revision_id = os.urandom(16)

    # Set this to the initial version defined by our protocol.
    document_version = INITIAL_DOCUMENT_VERSION

    # Integer document creation time.
    document_timestamp = int(time.time())

    dmk = generate_document_key()

    protected_document = protect_document(
        document_key=dmk,
        plaintext=file_bytes,
        document_id=document_id,
        document_version=document_version,
        revision_id=revision_id,
        document_timestamp=document_timestamp,
        owner=session["username"],
    )

    session.setdefault(
        "document_keys", {}
    )[document_id.hex()] = dmk

    challenge = get_challenge(session)
    if challenge is None:
        print("Could not obtain a challenge from the server.")
        return False

    signature, sequence_number, timestamp = sign_request(
        session, document_id, revision_id, protected_document
    )

    reply = send_request("POST", "/documents", {
        "challenge": challenge,
        "sequence_number": sequence_number,
        "timestamp": timestamp,
        "document_id": document_id.hex(),
        "revision_id": revision_id.hex(),
        "protected_document": protected_document.hex(),
        "signature": signature.hex()
    }, session_token=session["session_token"])

    print("\n" + "-" * 65)
    if reply.get("status") == "stored":
        print("Document uploaded successfully (encrypted with AES-128-GCM).")
        print("Document ID:", reply.get("document_id"))
        print("Revision ID:", reply.get("revision_id"))
    else:
        print(reply.get("error", reply.get("message", "Unable to upload document")))
    print("-" * 65)

    return reply.get("status") == "stored"


# -----------------------------------------------------------------
# List documents
# -----------------------------------------------------------------

def list_documents_menu(session):

    banner("LIST DOCUMENTS")

    reply = send_request(
        "GET",
        "/documents",
        session_token=session["session_token"],
    )

    if not reply.get("success", False):
        print(
            reply.get(
                "message",
                "Unable to list documents"
            )
        )
        return

    documents = reply.get("documents", [])

    if len(documents) == 0:
        print("No documents found.")
        return

    print()
    print("Stored documents:")
    print(LINE)

    for index, document in enumerate(
        documents,
        start=1
    ):
        print(f"{index}.")
        print(
            "   Document ID:",
            document.get("document_id")
        )
        print(
            "   Revision ID:",
            document.get("revision_id")
        )

    print(LINE)

#getting the public key
def get_public_key(session, peer_username):
    reply = send_request("GET", f"/users/{peer_username}/public_key",
                          session_token=session["session_token"])
    if not reply.get("success", False) or "x25519_public_key" not in reply:
        return None
    return {
        "x25519": bytes.fromhex(reply["x25519_public_key"]),
        "ed25519": bytes.fromhex(reply["ed25519_public_key"]),
    }

# -----------------------------------------------------------------
# Verify User 
# -----------------------------------------------------------------

def verify_or_check_peer(session, peer_username, peer_x25519_pub):
    trust_store = session.setdefault("trusted_peers", memory())
    status = trust_store.change_detect(peer_username, peer_x25519_pub)

    if status == "match":
        return True

    if status == "key has been changed":
        print("\n" + "!" * 65)
        print(f"WARNING: {peer_username}'s public key has CHANGED since last verified.")
        print("This could mean a new device -- or an impersonation attempt.")
        print("!" * 65)
        if input("Type 'accept' to trust the new key, anything else to cancel: ").strip().lower() != "accept":
            return False

    code = varification_code(session["x25519_public_key"], session["username"],
                              peer_x25519_pub, peer_username)
    print("\n" + "-" * 65)
    print(f"VERIFY THIS CODE WITH {peer_username} OVER A SEPARATE CHANNEL:")
    print(f"\n    {code}\n")
    print("-" * 65)
    if input("Did the codes match? (yes/no): ").strip().lower() != "yes":
        print("Verification failed or declined -- aborting.")
        return False

    trust_store.value(peer_username, peer_x25519_pub, code)
    return True


# -----------------------------------------------------------------
# Verify User menu 
# -----------------------------------------------------------------

def verify_user_menu(session):
    banner("7. VERIFY USER")

    peer_username = input(
        "Username to verify: "
    ).strip().lower()

    if peer_username == session["username"]:
        print("You cannot verify your own account.")
        return False

    peer_keys = get_public_key(
        session,
        peer_username
    )

    if peer_keys is None:
        print("Could not find that user.")
        return False

    return verify_or_check_peer(
        session,
        peer_username,
        peer_keys["x25519"]
    )

def share_menu(session):
    banner("2. SHARE DOCUMENT")
    document_id_hex = input("Document ID (hex): ").strip()
    peer_username = input("Share with (username): ").strip().lower()

    dmk = session.get("document_keys", {}).get(document_id_hex)
    if dmk is None:
        print("You don't have the key for this document (must be one you uploaded).")
        return False

    peer_keys = get_public_key(session, peer_username)
    if peer_keys is None:
        print("Could not find that user.")
        return False

    if not verify_or_check_peer(session, peer_username, peer_keys["x25519"]):
        return False

    # ephemeral ECDH wrap + sign, from earlier
    eph_priv, eph_pub = x_keygen()
    raw = x25519(eph_priv, peer_keys["x25519"])
    if raw == b"\x00" * 32:
        print("Key agreement produced an invalid result -- aborting.")
        return False
    wrap_key = hkdf(raw, WRAP_KEY_LEN, salt=None, info=WRAP_INFO)

    nonce = os.urandom(NONCE_LEN)
    document_id = document_id_hex
    timestamp = int(time.time())
    aad = _aad_for(session["username"], peer_username, document_id, timestamp)
    ct, tag = gcm_encrypt(wrap_key, nonce, dmk, aad)

    wrap = {
        "eph_pub": eph_pub.hex(),
        "nonce": nonce.hex(),
        "ct": ct.hex(),
        "tag": tag.hex(),
        "sender": session["username"],
        "recipient": peer_username,
        "document": document_id_hex,
        "timestamp": timestamp,
    }
    msg = canonical_bytes(wrap)
    wrap["signature"] = ed25519_sign(session["ed25519_seed"], msg).hex()

    reply = send_request("POST", "/shares", {
        "recipient": peer_username,
        "document_id": document_id_hex,
        "revision_id": input("Revision ID (hex) to share: ").strip(),
        "wrap": wrap,
    }, session_token=session["session_token"])

    print("\n" + "-" * 65)
    print("Document shared." if reply.get("status") == "shared"
          else reply.get("error", "Unable to share document"))
    print("-" * 65)
    return reply.get("status") == "shared"

def retrieve_shared_menu(session):
    banner("6. RETRIEVE SHARED DOCUMENT")

    # Get all documents shared with the logged-in user.
    reply = send_request(
        "GET",
        "/shares",
        session_token=session["session_token"]
    )

    shared_documents = reply.get(
        "shared_documents",
        []
    )

    # If nobody has shared a document with this user.
    if len(shared_documents) == 0:
        print("\n" + "-" * 65)
        print("No documents have been shared with you.")
        print("-" * 65)
        return False

    print("\nDocuments shared with you:")
    print("-" * 65)

    number = 1

    for document in shared_documents:
        print(str(number) + ")")
        print("   From:", document["sender"])
        print("   Document ID:", document["document_id"])
        print("   Revision ID:", document["revision_id"])
        print()
        number += 1

    print("-" * 65)

    choice = input(
        "Select document number: "
    ).strip()

    try:
        choice = int(choice)
    except ValueError:
        print("Invalid selection.")
        return False

    if choice < 1 or choice > len(shared_documents):
        print("Invalid selection.")
        return False

    selected_document = shared_documents[
        choice - 1
    ]

    document_id_hex = selected_document[
        "document_id"
    ]

    revision_id_hex = selected_document[
        "revision_id"
    ]

    # Get the selected share object from the server.
    reply = send_request(
        "GET",
        f"/shares/{document_id_hex}/{revision_id_hex}",
        session_token=session["session_token"]
    )

    wrap = reply.get("wrap")

    if wrap is None:
        print("No share found for this document.")
        return False

    sender_username = wrap["sender"]

    # Get the sender's public keys.
    sender_keys = get_public_key(
        session,
        sender_username
    )

    if sender_keys is None:
        print("Could not find the sender's public key.")
        return False

    # Verify or check the sender's trusted public key.
    if not verify_or_check_peer(
        session,
        sender_username,
        sender_keys["x25519"]
    ):
        return False

    # Verify the sender's signature on the wrap object.
    msg = canonical_bytes(
        {
            k: v
            for k, v in wrap.items()
            if k != "signature"
        }
    )

    if not ed25519_verify(
        sender_keys["ed25519"],
        msg,
        bytes.fromhex(wrap["signature"])
    ):
        print(
            "Wrap object signature verification FAILED -- rejecting."
        )
        return False

    # Use X25519 to derive the shared secret.
    raw = x25519(
        session["x25519_private_key"],
        bytes.fromhex(wrap["eph_pub"])
    )

    if raw == b"\x00" * 32:
        print(
            "Key agreement produced an invalid result -- rejecting."
        )
        return False

    # Derive the AES wrapping key.
    wrap_key = hkdf(
        raw,
        WRAP_KEY_LEN,
        salt=None,
        info=WRAP_INFO
    )

    # Rebuild the same AAD used by the sender.
    aad = _aad_for(
        wrap["sender"],
        wrap["recipient"],
        wrap["document"],
        wrap["timestamp"]
    )

    # Decrypt the document key.
    try:
        dmk = gcm_decrypt(
            wrap_key,
            bytes.fromhex(wrap["nonce"]),
            bytes.fromhex(wrap["ct"]),
            bytes.fromhex(wrap["tag"]),
            aad
        )

    except ValueError:
        print(
            "Failed to unwrap document key -- rejecting."
        )
        return False

    # Save the document key in this client session.
    session.setdefault(
        "document_keys",
        {}
    )[document_id_hex] = dmk

    print("\n" + "-" * 65)
    print("Share verified and document key unwrapped successfully.")
    print("You can now use Retrieve Document to open the document.")
    print("-" * 65)

    return True
# -----------------------------------------------------------------
# Retrieve
# -----------------------------------------------------------------

def retrieve_menu(session):
    banner("4. RETRIEVE DOCUMENT")

    document_id_hex = input(
        "Document ID (hex): "
    ).strip()

    revision_id_hex = input(
        "Revision ID (hex): "
    ).strip()

    try:
        document_id = bytes.fromhex(
            document_id_hex
        )

        revision_id = bytes.fromhex(
            revision_id_hex
        )

    except ValueError:
        print(
            "Invalid document ID or revision ID format."
        )
        return False

    dmk = session.get(
        "document_keys",
        {}
    ).get(document_id_hex)

    if dmk is None:
        print(
            "You don't have the decryption key "
            "for this document"
        )
        print(
            "(it wasn't uploaded by you in this "
            "session, and Share is not built yet)."
        )
        return False

    challenge = get_challenge(session)

    if challenge is None:
        print(
            "Could not obtain a challenge "
            "from the server."
        )
        return False

    signature, sequence_number, timestamp = sign_request(
        session,
        document_id,
        revision_id
    )

    reply = send_request(
        "GET",
        f"/documents/{document_id_hex}/{revision_id_hex}",
        session_token=session["session_token"],
        extra_headers={
            "X-Challenge": challenge,
            "X-Sequence-Number": str(sequence_number),
            "X-Timestamp": str(timestamp),
            "X-Signature": signature.hex()
        }
    )

    print("\n" + "-" * 65)

    if "protected_document" in reply:

        protected_document = bytes.fromhex(reply["protected_document"])

        try:
            opened_document = open_protected_document(document_key=dmk,protected_document=protected_document,)

            file_bytes = opened_document["plaintext"]

        except (ValueError, KeyError):
            print("Document failed integrity/authenticity ""verification -- rejected.")
            print("-" * 65)
            return False

        print(f"Document retrieved and decrypted "f"successfully ({len(file_bytes)} bytes).")

        save_path = input("Save decrypted content to (path): ").strip()

        try:
            with open(save_path, "wb") as file:
                file.write(file_bytes)

            print(f"Saved to {save_path}")

        except OSError as error:
            print(f"Could not save file: {error}")

    else:
        print(reply.get("error",reply.get("message","Unable to retrieve document")))
    print("-" * 65)

    return "protected_document" in reply

# -----------------------------------------------------------------
# Logged-In Menu
# -----------------------------------------------------------------

def logged_in_menu(session):
    username = session["username"]
    while True:
        banner("SECUREVAULT CLIENT")

        print(
            f"  Logged in as: {username}"
        )

        print("-" * 65)

        print("  1) Upload Document")
        print("  2) Share Document")
        print("  3) List Documents")
        print("  4) Retrieve Document")
        print("  5) Change Password")
        print("  6) Retrieve Shared Document")
        print("  7) Verify User")

        print("-" * 65)
        print("  0) Logout")
        print(LINE)

        choice = input(
            "Enter your choice: "
        ).strip()

        if choice == "1":
            upload_menu(session)
        elif choice == "2":
            share_menu(session)
        elif choice == "3":
            list_documents_menu(session)

        elif choice == "4":
             retrieve_menu(session)

        elif choice == "5":
            change_password_menu(session)
        elif choice == "6":
            retrieve_shared_menu(session)
        elif choice == "7":
            verify_user_menu(session)

        elif choice == "0":
            print(
                "Logged out successfully."
            )
            break

        else:
            print(
                "Invalid choice. Please try again."
            )


# -----------------------------------------------------------------
# Main Menu
# -----------------------------------------------------------------

def main():
    # First make sure the server is running.
    if not check_server():
        return

    while True:
        banner("SECUREVAULT CLIENT")

        print("  1) Create Account")
        print("  2) Login")

        print("-" * 65)

        print("  0) Exit")

        print(LINE)

        choice = input(
            "Enter your choice: "
        ).strip()

        if choice == "1":
            signup_menu()

        elif choice == "2":
            login_menu()

        elif choice == "0":
            print("Goodbye.")
            break

        else:
            print(
                "Invalid choice. Please try again."
            )


# -----------------------------------------------------------------
# Program Entry Point
# -----------------------------------------------------------------

if __name__ == "__main__":
    main()
