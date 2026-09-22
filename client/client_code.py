import requests
import time
from getpass import getpass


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

def send_request(
    method,
    endpoint,
    json_body=None,
    session_token=None,
    headers=None
):
    url = SERVER_URL + endpoint

    if headers is None:
        headers = {}

    if session_token is not None:
        headers["Authorization"] = "Bearer " + session_token

    try:
        response = requests.request(
            method,
            url,
            json=json_body,
            headers=headers,
            timeout=10
        )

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
        print(
            "Unable to connect to SecureVault server."
        )
        return False

    print(
        "Connected to SecureVault server successfully."
    )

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

    print(
        reply.get(
            "message",
            "Unable to create account"
        )
    )

    print("-" * 65)

    return reply.get(
        "success",
        False
    )


# -----------------------------------------------------------------
# Login
# -----------------------------------------------------------------

def login_menu():
    banner("2. LOGIN")

    username = input("Username: ")
    password = getpass("Password: ")

    reply = send_request(
        "POST",
        "/login",
        {
            "username": username,
            "password": password,
        }
    )

    print("\n" + "-" * 65)

    print(
        reply.get(
            "message",
            "Invalid username or password"
        )
    )

    print("-" * 65)

    if not reply.get("success", False):
        return False

    session_token = reply.get(
        "session_token"
    )

    if not isinstance(session_token, str):
        print(
            "Invalid session response from server."
        )
        return False

    logged_in_menu(
        username.strip().lower(),
        session_token
    )

    return True

# -----------------------------------------------------------------
# Change Password
# -----------------------------------------------------------------

def change_password_menu(session_token):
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
        session_token=session_token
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
# Challenge
# -----------------------------------------------------------------

def request_challenge(username):
    reply = send_request(
        "POST",
        "/challenge",
        {
            "sender": username
        }
    )

    if not reply.get("success", False):
        print(
            reply.get(
                "message",
                "Unable to obtain challenge"
            )
        )
        return None

    return reply.get("challenge")


# -----------------------------------------------------------------
# Upload Transport
# -----------------------------------------------------------------

def send_protected_document(
    username,
    document_id,
    revision_id,
    protected_document,
    sequence_number,
):
    # Get a fresh challenge from the server.
    challenge = request_challenge(
        username
    )

    if challenge is None:
        return False

    # Build the request expected by the server.
    request_body = {
        "sender": username,
        "challenge": challenge,
        "sequence_number": sequence_number,
        "timestamp": time.time(),
        "document_id": document_id.hex(),
        "revision_id": revision_id.hex(),
        "protected_document": protected_document.hex(),
    }

    # Send the protected document to the server.
    reply = send_request(
        "POST",
        "/documents",
        request_body
    )

    print("\n" + "-" * 65)

    if reply.get("success", False):
        print(
            "Document stored successfully."
        )

        print(
            "Document ID:",
            reply.get("document_id")
        )

        print(
            "Revision ID:",
            reply.get("revision_id")
        )

    else:
        print(
            reply.get(
                "message",
                "Unable to store document"
            )
        )

    print("-" * 65)

    return reply.get(
        "success",
        False
    )
#------------------------------------------------
#list document 
#----------------------------------------------------------
def list_documents_menu(session_token):

    banner("LIST DOCUMENTS")

    reply = send_request(
        "GET",
        "/documents",
        session_token=session_token,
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

# -----------------------------------------------------------------
# Retrieve Transport
# -----------------------------------------------------------------

def retrieve_protected_document(
    username,
    document_id,
    revision_id,
    sequence_number,
):
    # Get a fresh challenge from the server.
    challenge = request_challenge(
        username
    )

    if challenge is None:
        return None

    # Build freshness headers expected by the server.
    headers = {
        "X-Sender": username,
        "X-Challenge": challenge,
        "X-Sequence-Number": str(
            sequence_number
        ),
        "X-Timestamp": str(
            time.time()
        ),
    }

    # Build the document retrieval endpoint.
    endpoint = (
        "/documents/"
        + document_id.hex()
        + "/"
        + revision_id.hex()
    )

    # Request the protected document.
    reply = send_request(
        "GET",
        endpoint,
        headers=headers
    )

    if not reply.get("success", False):
        print(
            reply.get(
                "message",
                "Unable to retrieve document"
            )
        )
        return None

    protected_document_hex = reply.get(
        "protected_document"
    )

    if not isinstance(
        protected_document_hex,
        str
    ):
        print(
            "Invalid document returned by server."
        )
        return None

    # Convert hexadecimal data back to bytes.
    try:
        protected_document = bytes.fromhex(
            protected_document_hex
        )

    except ValueError:
        print(
            "Invalid document returned by server."
        )
        return None

    return protected_document


# -----------------------------------------------------------------
# Logged-In Menu
# -----------------------------------------------------------------

def logged_in_menu(
    username,
    session_token
):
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

        print("-" * 65)
        print("  0) Logout")
        print(LINE)

        choice = input(
            "Enter your choice: "
        ).strip()

        if choice == "1":
            banner("1. UPLOAD DOCUMENT")

            print(
                "Upload Document will be added next."
            )

        elif choice == "2":
            banner("2. SHARE DOCUMENT")

            print(
                "Share Document will be added later."
            )

        elif choice == "3":
            list_documents_menu(session_token)

        elif choice == "4":
            banner("4. RETRIEVE DOCUMENT")

            print(
                "Retrieve Document will be added next."
            )

        elif choice == "5":
            change_password_menu(session_token)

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