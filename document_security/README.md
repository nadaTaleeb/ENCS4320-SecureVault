# Document Security Module — Nora

## Responsibilities

This module is responsible for:

- AES-128-GCM document encryption and decryption.
- Generation of a fresh 16-byte Document Master Key for each document.
- Generation and management of unique 12-byte AES-GCM nonces.
- Use of a full 16-byte authentication tag.
- Authentication of operational metadata using canonical AAD.
- Encryption of private metadata with the document contents.
- Serialization and strict parsing of protected document objects.
- Rejection of modified ciphertext, metadata, or authentication tags.
- Releasing no plaintext when verification fails.

## Dependencies

- Nada provides the document freshness fields: Document ID, Document Version, Revision ID, and optional timestamp.
- Nora includes these fields in the authenticated AAD.
- Nora generates the DMK and passes it locally to Hala’s module.
- Hala wraps the DMK for each authorized recipient and signs the protected document object.

## Status

- x Research and algorithm selection completed.
- x AES-128-GCM parameters selected.
- x Metadata protection design completed.
- x Programming language confirmed.
- x AES implementation started.
- AES-GCM implementation completed.
- Protected-object format implemented.
-  Unit and tampering tests completed.
-  Integration with Nada and Hala completed.
