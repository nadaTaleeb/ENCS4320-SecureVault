# ENCS4320-SecureVault
SecureVault: A Multi-User Encrypted Document Exchange System

A multi-user encrypted document exchange system implemented in Python.

Developed for ENCS4320 — Applied Cryptography at Birzeit University.

## Project Description

SecureVault allows users to upload, store, and share encrypted documents through a menu-driven client connected to a Flask server.

Documents are encrypted on the client before uploading. When sharing a document, its encryption key is wrapped for the intended recipient. The recipient verifies the share and unwraps the key locally to decrypt the document.

The project includes document integrity verification, user authentication, digital signatures, request replay protection, and document revision freshness checks.

## Project Structure

- client/ — Menu-driven client for account management, document upload, sharing, retrieval, and user verification.
- server/ — Flask server and document storage operations.
- document_security/ — AES-128, GCM, document encryption, authenticated metadata, and document serialization.
- credentials/ — Password processing and encrypted private-key protection.
- public_key/ — X25519 key agreement, Ed25519 signatures, HKDF, document-key wrapping, and public-key verification.
- anti_replay_and_document_freshness/ — Request replay protection and document revision freshness checks.
- anti_replay/ — Persistent replay and freshness state files.
- server_storage/documents/ — Stored encrypted document revisions.
- sample_documents_to_test/ — Sample documents for testing.
- research-and-investigation/ — Cryptographic research and design decisions.
- README.md — Project overview and usage instructions.

## Features

- Create accounts and log in.
- Change account passwords.
- Protect stored private keys using password-derived encryption.
- Encrypt documents using AES-128-GCM.
- Authenticate document metadata alongside encrypted content.
- Upload, list, and retrieve encrypted documents.
- Share document keys with intended recipients.
- Sign and verify requests and shared-key objects.
- Verify public keys through an independent verification code.
- Detect changes to previously trusted public keys.
- Check request challenges, timestamps, and sequence numbers.
- Check document versions, revision IDs, and timestamps.
- Test cryptographic operations and rejection of invalid inputs.

## Cryptographic Components

| Component | Purpose |
|-----------|---------|
| AES-128-GCM | Document and key-wrapping encryption with integrity verification |
| X25519 | Shared-secret establishment for document-key wrapping |
| Ed25519 | Digital signatures |
| HKDF | Derivation of wrapping keys and separation of key purposes |
| PBKDF2-HMAC-SHA-256 | Password-based key derivation |
| Authenticated Additional Data (AAD) | Binding document metadata to encrypted content |

## Running the Project

Run the following commands from the project root.

Create a virtual environment and install dependencies:

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install flask requests pytest cryptography
    pip install requests
    install cryptography
    install ed25519
    python -m pip install pytest
Start the server:

    .\.venv\Scripts\python.exe -m server.server_app

Open another terminal and start the client:

    .\.venv\Scripts\python.exe -m client.client_code

The local server address is:

    http://127.0.0.1:5000

## Testing

Run the automated tests:

    .\.venv\Scripts\python.exe -m pytest -v

Tests are located in the verification test directories within the project modules.

For a manual ciphertext-tampering demonstration, upload a sample document, modify its stored ciphertext, and attempt to retrieve and decrypt it. Authentication verification should reject the modified document.


## Team Members

- Nora Nateel
- Hala Sarsour
- Nada Taleeb
Dr. Ahmad Shawahneh

## Instructor

Dr. Ahmad Shawahneh
