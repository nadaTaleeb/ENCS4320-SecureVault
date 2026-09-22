# Main entry point for the SecureVault server.
import secrets
from flask import Flask, jsonify, request
from credentials.signup import sign_up
from credentials.login import login
from credentials.change_password import change_password
from public_key.ed25519 import verify as verify_signature

from anti_replay_and_document_freshness.request_anti_replay import (
    CHALLENGE_EXPIRY_SECONDS,
    check_challenge,
    check_freshness,
    commit_sequence,
    consume_challenge,
    create_challenge,
)

from server.document_storage import (
    load_protected_document,
    store_protected_document,
    list_stored_documents,
     get_document_owner,
)

def create_app() -> Flask:
    # Create the Flask application.
    app = Flask(__name__)
    users = {}
    # Store active challenges temporarily in server memory.
    challenges = {}
    sessions = {}

    @app.get("/health")
    def health_check():
        # Confirm that the server is running.
        return jsonify(
            {
                "status": "ok",
                "service": "SecureVault Server",
            }
        ), 200

    @app.post("/signup")
    def signup():
        # Read the JSON body sent by the client.
        request_data = request.get_json(silent=True )

        if not isinstance(request_data, dict):
            return jsonify(
                {
                    "success": False,
                    "message": "Unable to create account",
                }
            ), 400

        username = request_data.get("username")
        password = request_data.get("password")

        success, message = sign_up(
            username,
            password,
            users,
        )

        if not success:
            return jsonify(
                {
                    "success": False,
                    "message": message,
                }
            ), 400

        return jsonify(
            {
                "success": True,
                "message": message,
            }
        ), 201

    @app.post("/login")
    def login_route():
        # Read the JSON body sent by the client.
        request_data = request.get_json(
            silent=True
        )

        if not isinstance(request_data, dict):
            return jsonify(
                {
                    "success": False,
                    "message": "Invalid username or password",
                }
            ), 400

        username = request_data.get("username")
        password = request_data.get("password")

        success, message = login(
            username,
            password,
            users,
        )

        if not success:
            return jsonify(
                {
                    "success": False,
                    "message": message,
                }
            ), 401

        normalized_username = (
            username.strip().lower()
        )

        session_token = secrets.token_urlsafe(32)

        sessions[session_token] = (
            normalized_username
        )
        record = users[normalized_username]
        return jsonify(
            {
                "success": True,
                "message": message,
                "session_token": session_token,
            }
        ), 200

    @app.post("/change_password")
    def change_password_route():
        # Read the session token from the Authorization header.
        authorization = request.headers.get(
            "Authorization",
            ""
        )

        if not authorization.startswith("Bearer "):
            return jsonify(
                {
                    "success": False,
                    "message": "Unauthorized",
                }
            ), 401

        session_token = authorization[
            len("Bearer "):
        ].strip()

        # Check that the session exists.
        if session_token not in sessions:
            return jsonify(
                {
                    "success": False,
                    "message": "Unauthorized",
                }
            ), 401

        # Find the logged-in username.
        username = sessions[
            session_token
        ]

        if username not in users:
            return jsonify(
                {
                    "success": False,
                    "message": "Unauthorized",
                }
            ), 401

        # Read request body.
        request_data = request.get_json(
            silent=True
        )

        if not isinstance(request_data, dict):
            return jsonify(
                {
                    "success": False,
                    "message": "Unable to change password",
                }
            ), 400

        old_password = request_data.get(
            "old_password"
        )

        new_password = request_data.get(
            "new_password"
        )

        # Get this user's credential record.
        record = users[
            username
        ]

        # Use the existing credentials implementation.
        success, message = change_password(
            record,
            old_password,
            new_password
        )

        if not success:
            return jsonify(
                {
                    "success": False,
                    "message": message,
                }
            ), 400

        return jsonify(
            {
                "success": True,
                "message": message,
            }
        ), 200

    @app.post("/challenge")
    def issue_challenge():
        # Read the JSON body sent by the client.
        request_data = request.get_json(
            silent=True
        )

        if not isinstance(request_data, dict):
            return jsonify(
                {
                    "error": "Request body must be JSON",
                }
            ), 400

        sender = request_data.get("sender")

        challenge = create_challenge(
            sender=sender,
            challenges=challenges,
        )

        if challenge is None:
            return jsonify(
                {
                    "error": "A valid sender is required",
                }
            ), 400

        return jsonify(
            {
                "sender": sender.strip().lower(),
                "challenge": challenge,
                "expires_in_seconds": (
                    CHALLENGE_EXPIRY_SECONDS
                ),
            }
        ), 201

    @app.get("/documents")
    def list_documents():

        authorization = request.headers.get(
            "Authorization",
            ""
        )

        if not authorization.startswith("Bearer "):
            return jsonify({
                "success": False,
                "message": "Unauthorized"
            }), 401

        session_token = authorization[7:]

        if session_token not in sessions:
            return jsonify({
                "success": False,
                "message": "Unauthorized"
            }), 401

        username = sessions[session_token]

        documents = list_stored_documents(owner=username)

        return jsonify({
            "success": True,
            "username": username,
            "documents": documents
        }), 200

    
    @app.post("/documents")
    def store_document():
        # Read the JSON body sent by the client.
        request_data = request.get_json(
            silent=True
        )

        if not isinstance(request_data, dict):
            return jsonify(
                {
                    "error": "Request body must be JSON",
                }
            ), 400

        sender = request_data.get("sender")
        challenge = request_data.get("challenge")
        sequence_number = request_data.get("sequence_number")
        timestamp = request_data.get("timestamp")   
        document_id_hex = request_data.get(
            "document_id"
        )

        revision_id_hex = request_data.get(
            "revision_id"
        )

        protected_document_hex = request_data.get(
            "protected_document"
        )

        if not all(
            isinstance(value, str)
            for value in (
                document_id_hex,
                revision_id_hex,
                protected_document_hex,
            )
        ):
            return jsonify(
                {
                    "error": "Missing or invalid document fields",
                }
            ), 400

        try:
            document_id = bytes.fromhex(
                document_id_hex
            )

            revision_id = bytes.fromhex(
                revision_id_hex
            )

            protected_document = bytes.fromhex(
                protected_document_hex
            )

        except ValueError:
            return jsonify(
                {
                    "error": "Document fields must contain valid hexadecimal data",
                }
            ), 400
        
        if not check_challenge(
            sender=sender,
            challenge=challenge,
            challenges=challenges,
        ):
            return jsonify(
                {
                    "error": "Invalid or expired challenge",
                }
            ), 401

        if not check_freshness(
            sender=sender,
            sequence_number=sequence_number,
            timestamp=timestamp,
        ):
            return jsonify(
                {
                    "error": "Request is stale or replayed",
                }
            ), 409

        if not consume_challenge(
            sender=sender,
            challenge=challenge,
            challenges=challenges,
        ):
            return jsonify(
                {
                    "error": "Challenge could not be consumed",
                }
            ), 401

        stored = store_protected_document(
            document_id=document_id,
            revision_id=revision_id,
            protected_document=protected_document,
            owner=sender
        )
        
        if not stored:
            return jsonify(
                {
                    "error": "Document could not be stored",
                }
            ), 409
        
        if not commit_sequence(
            sender=sender,
            sequence_number=sequence_number,
        ):
            return jsonify(
                {
                    "error": "Could not update replay state",
                }
            ), 500
        
        return jsonify(
            {
                "status": "stored",
                "document_id": document_id_hex,
                "revision_id": revision_id_hex,
            }
        ), 201

    @app.get("/documents/<document_id_hex>/<revision_id_hex>")
    def get_document(
        document_id_hex: str,
        revision_id_hex: str,
    ):
        authorization = request.headers.get("Authorization", "")
        if not authorization.startswith("Bearer "):
            return jsonify({"error": "Unauthorized"}), 401
        session_token = authorization[len("Bearer "):].strip()
        if session_token not in sessions:
            return jsonify({"error": "Unauthorized"}), 401
        sender = sessions[session_token]

        challenge = request.headers.get("X-Challenge")
        sequence_number = request.headers.get(
            "X-Sequence-Number"
        )
        timestamp = request.headers.get(
            "X-Timestamp"
        )
        try:
            sequence_number = int(sequence_number)
            timestamp = float(timestamp)

        except (TypeError, ValueError):
            return jsonify(
                {
                    "error": "Invalid request freshness data",
                }
            ), 400

        # Convert the hexadecimal IDs back to bytes.
        try:
            document_id = bytes.fromhex(
                document_id_hex
            )

            revision_id = bytes.fromhex(
                revision_id_hex
            )

        except ValueError:
            return jsonify(
                {
                    "error": "Document IDs must be valid hexadecimal data",
                }
            ), 400


        owner = get_document_owner(document_id, revision_id)
        if owner is None or owner != sender:
            return jsonify({"error": "Document revision not found"}), 404    

        signature_hex = request.headers.get("X-Signature")
        try:
            signature = bytes.fromhex(signature_hex)
        except (ValueError, TypeError):
            return jsonify({"error": "Invalid request data"}), 400

        signed_message = (
            document_id + revision_id
            + str(sequence_number).encode("utf-8")
            + str(timestamp).encode("utf-8")
        )
        sender_public_key = users[sender].ed25519_public_key
        if not verify_signature(sender_public_key, signed_message, signature):
            return jsonify({"error": "Invalid signature"}), 401

        
        if not check_challenge(
            sender=sender,
            challenge=challenge,
            challenges=challenges,
        ):
            return jsonify(
                {
                    "error": "Invalid or expired challenge",
                }
            ), 401

        if not check_freshness(
            sender=sender,
            sequence_number=sequence_number,
            timestamp=timestamp,
        ):
            return jsonify(
                {
                    "error": "Request is stale or replayed",
                }
            ), 409

        if not consume_challenge(
            sender=sender,
            challenge=challenge,
            challenges=challenges,
        ):
            return jsonify(
                {
                    "error": "Challenge could not be consumed",
                }
            ), 401
        protected_document = load_protected_document(
            document_id=document_id,
            revision_id=revision_id,
        )

        if protected_document is None:
            return jsonify(
                {
                    "error": "Document revision not found",
                }
            ), 404

        if not commit_sequence(
            sender=sender,
            sequence_number=sequence_number,
        ):
            return jsonify(
                {
                    "error": "Could not update replay state",
                }
            ), 500
        
        return jsonify(
            {
                "document_id": document_id_hex,
                "revision_id": revision_id_hex,
                "protected_document": protected_document.hex(),
            }
        ), 200
    
    return app


app = create_app()


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
    )