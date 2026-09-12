
### Final Decision
---  

### PBKDF2-HMAC-SHA-256 for Password Protection — Section 7.1

SecureVault will use *PBKDF2-HMAC-SHA-256* as its password-based key derivation function. It was selected because it is a standardized and widely analyzed construction that provides a practical balance between security, implementation complexity, and testability.

Each user will have a unique 16-byte (128-bit) random salt generated using a cryptographically secure random-number generator. The salt is not secret and will be stored with the user’s credential record. PBKDF2 will produce 32 bytes of password-derived key material.

Separate purpose-specific keys will be derived using *HKDF-SHA-256* with distinct domain-separation labels for password verification and private-key protection. This prevents the same cryptographic key from being reused for different purposes. The user’s private key will be stored only in authenticated-encrypted form.

When a user changes the password, the private key will first be recovered using the protection key derived from the old password. It will then be re-encrypted using a new key derived from the new password and a newly generated random salt. Therefore, changing the password does not require generating a new public/private key pair or changing the user’s cryptographic identity.

PBKDF2 is not memory-hard and consequently provides less resistance to large-scale GPU-based password guessing than scrypt or Argon2. However, scrypt and Argon2 introduce additional implementation and testing complexity. Bcrypt was also rejected because it would require an additional Blowfish-based construction, while a custom KDF would lack comparable standardization and independent security analysis. Therefore, PBKDF2-HMAC-SHA-256 was selected as the most suitable option for SecureVault.

The exact PBKDF2 iteration count will be determined during implementation through benchmarking. The final report will state the selected iteration count, measured execution time, testing device, and the resulting balance between login performance and resistance to offline password guessing.

---

###  Dummy KDF Computation

We chose the **dummy KDF computation** to prevent username enumeration through login timing differences. Without this protection, a login attempt for a nonexistent username could return much faster because no password verification KDF would be performed, while an attempt using a valid username with an incorrect password would require the full PBKDF2-HMAC-SHA-256 computation. An attacker could repeatedly measure this timing difference to determine which usernames correspond to real accounts, even if both cases return the same error message.

To prevent this leakage, when a username does not exist, our server will still perform a PBKDF2-HMAC-SHA-256 dummy computation using fixed dummy credential data and the same KDF parameters used for normal password verification. Therefore, both a nonexistent username and an incorrect password require approximately the same expensive KDF computation before the server returns a response. In both cases, the server will also return the same generic error message, such as "Invalid username or password", so neither the response content nor the main KDF timing difference reveals whether the account exists.

We selected this approach because it directly addresses the largest and most easily measurable timing difference in the login process while adding only one bounded KDF computation for failed attempts involving nonexistent usernames. This provides a simple and practical defense against username enumeration and helps satisfy SecureVault's requirement that failed login attempts must not reveal account existence through either the response message or its execution time.

---

1. Plaintext Protection and Confidentiality — Section 7.2

SecureVault will protect each document revision using AES-128-GCM. A fresh random 128-bit Document Master Key (DMK) will be generated for each document, and a unique 96-bit nonce will be used for every encryption performed under that key. The authentication tag will use the full 128-bit length.

AES-GCM is an authenticated-encryption-with-associated-data (AEAD) construction. It encrypts the plaintext to provide confidentiality and authenticates both the ciphertext and the associated metadata to provide integrity. Therefore, the server may store and transmit the protected object but cannot read the document plaintext without possessing the DMK.

This protection is valid only if the DMK remains secret and the same nonce is never reused with the same key. Nonces must be generated using a cryptographically secure random-number generator, and the implementation must prevent accidental reuse across crashes or restarts. Any performance claim concerning hardware acceleration will be supported by measurements from the final implementation.


---

2. Metadata Protection and Cryptographic Binding — Sections 7.2 and 7.6

SecureVault distinguishes between operational metadata and private metadata. Operational fields required for parsing, routing, freshness verification, and key selection may remain in cleartext, but they must be authenticated. These fields include the protocol version, object type, document identifier, document version, revision identifier, owner identity, algorithm identifiers, nonce, ciphertext length, and creation timestamp when present.

These fields will be serialized using one deterministic canonical encoding and supplied to AES-GCM as Additional Authenticated Data (AAD). AES-GCM does not encrypt the AAD, but it includes it when calculating the authentication tag. Therefore, changing an authenticated field, replacing it with metadata from another document, or attaching the ciphertext to a different document identifier will cause tag verification to fail.

Metadata that may reveal private information, such as the original filename, MIME type, document description, and exact plaintext size, should be included inside the encrypted plaintext rather than exposed as AAD. Metadata confidentiality is not required for every operational field, but metadata integrity and binding are required.

The recipient must not release the plaintext or trust any authenticated metadata unless AES-GCM tag verification succeeds.


---

3. Key Design and Envelope Encryption — Sections 7.2 and 7.3

Each document will have a fresh random 16-byte Document Master Key (DMK). The document plaintext will be encrypted once per revision using AES-128-GCM, producing one protected document object.

The DMK will then be delivered separately to every authorized recipient. When the sender and recipient are online, they will generate fresh ephemeral X25519 key pairs and use X25519 to calculate a shared secret. HKDF-SHA-256 will derive a 16-byte AES wrapping key from that shared secret and the authenticated session context. The wrapping key will then be used with AES-128-GCM to encrypt the DMK for that recipient.

The key-wrapping object must authenticate the sender identity, recipient identity, document identifier, document version, revision identifier, ephemeral public keys, algorithm identifiers, and protocol context. After successful completion, ephemeral private keys and derived shared secrets must be erased when practical.

Adding a new recipient requires creating a new wrapped-DMK object but does not require encrypting the document plaintext again. Revocation prevents the revoked user from receiving future keys or revisions, but it cannot make a document unreadable if that user already downloaded and decrypted an earlier revision.


--- 

4. Fail-Closed Verification — Sections 7.6 and 8

SecureVault will use strict parsing and fail-closed verification. An object must first pass its length, version, type, and encoding checks. The client must then verify the expected document identifier, freshness values, digital signature, key-wrapping authentication tag, and document AES-GCM authentication tag, as applicable.

No plaintext, DMK, metadata, or state update may be released or accepted until all required checks succeed. If any parsing or cryptographic verification step fails, the client must reject the complete object, discard temporary sensitive values when practical, and return a generic failure message without revealing which check failed.

The implementation will use established constant-time library operations for authentication-tag and signature verification where available. Timing resistance will not be claimed solely from the design; relevant behavior must be reviewed and tested during implementation.

---

5. Ephemeral X25519 Key Agreement — Sections 7.3 and 7.4

SecureVault will use fresh ephemeral X25519 key pairs to establish a shared secret between two online clients. X25519 provides key agreement, but it does not authenticate the participants and does not prevent a man-in-the-middle attack by itself. Authentication is provided separately by verified long-term Ed25519 identity keys and digital signatures covering the session transcript and both ephemeral X25519 public keys.

Each party must validate the received X25519 input according to RFC 7748 and reject an all-zero shared-secret result. The shared secret must not be used directly as an encryption key. Instead, HKDF-SHA-256 will derive separate purpose-specific keys using the session identifier, participant identities, public keys, and explicit domain-separation labels.

Fresh ephemeral key pairs must be generated for each key-delivery session and deleted after use. Under these conditions, compromise of a long-term identity key does not reveal shared secrets from previously completed sessions, which provides forward secrecy for the session key exchange. This does not erase document keys or plaintext that were previously stored by a recipient.

X25519 public keys are 32 bytes. Performance comparisons with RSA or finite-field Diffie–Hellman must be supported by measurements from the final implementation rather than assumed.


---

6. Digital Signatures Using Ed25519 — Sections 7.3 and 7.5

SecureVault will use Ed25519 for digital signatures. Ed25519 is an EdDSA signature scheme and must not be described as ECDSA. Each user will have a long-term Ed25519 identity key pair. The private key remains under the user’s control, while the verified public key is associated with the user’s canonical username.

The document owner will sign the canonical protected-document object, including its authenticated header, nonce, ciphertext, and AES-GCM authentication tag. Session messages will also be signed when participant authentication is required, particularly to bind both participants, both ephemeral X25519 public keys, the session identifier, and the intended protocol operation.

AES-GCM tags can be generated by anyone possessing the symmetric key, so they cannot prove to a third party which authorized user created an object. An Ed25519 signature can provide stronger sender attribution because only the holder of the corresponding private signing key should be capable of generating it. Any non-repudiation claim, however, depends on the reliability of the username-to-public-key binding and the protection of the private key.

Ed25519 public keys and signatures are 32 and 64 bytes respectively. Because Ed25519 is not one of the ECDSA/RSA/DSA names explicitly listed among the project examples, the team should confirm that using Ed25519 is accepted by the instructor.


---


7. Selected Curves and Matched Security Level — Section 7.3

The selected asymmetric algorithms are X25519 for ephemeral Diffie–Hellman key agreement and Ed25519 for digital signatures. Ed25519 implements EdDSA, not ECDSA. Although X25519 and Ed25519 are related to Curve25519, their keys have different meanings and must not be treated as interchangeable.

Both algorithms use 32-byte public keys and provide approximately a 128-bit classical security level. This is consistent with the selected AES-128-GCM document encryption and HKDF-SHA-256 key derivation. The strength of password authentication remains limited by password entropy and by the measured Password-Based Key Derivation Function parameters.

The implementation must use distinct key pairs for X25519 key agreement and Ed25519 signing. It must also enforce algorithm identifiers, exact key lengths, canonical encodings, rejection of malformed values, and rejection of an all-zero X25519 shared secret.

---

8. Trusting Long-Term Public Keys — Section 7.4

The server is not trusted to provide authentic public keys. Therefore, the verification code must authenticate the users’ long-term Ed25519 identity public keys, not their temporary X25519 session keys.

For users A and B, each client constructs a canonical record containing a protocol domain label and both canonical username–Ed25519-public-key pairs. The two records are sorted deterministically before hashing so that both clients calculate the same result regardless of who initiated the verification:

verification_code = SHA-256("SecureVault identity verification v1" || canonical_sorted_identity_records)

Every variable-length field must be length-prefixed, and public keys must use their exact canonical 32-byte encoding. The complete SHA-256 result should be compared, for example as 64 hexadecimal characters, through an independent authenticated channel such as an in-person meeting or a verified voice call. A very short code must not be used because truncation increases the probability that an incorrect key is accepted.

After a successful comparison, each client pins the verified mapping between the canonical username and Ed25519 public key. If that key later changes, the client must show a clear warning and require a new out-of-band verification. On the first interaction, a key remains unverified until this comparison is completed.

This approach protects against server key-substitution attacks only when the independent comparison channel is authentic and the users compare the complete code correctly.


9. Document and Message Freshness — Sections 7.6 and 8

Every document contains a unique 16-byte Document ID, a monotonically increasing 64-bit Document Version, and a fresh random 16-byte Revision ID. An optional 64-bit creation timestamp may also be included, but security decisions must not depend on synchronized clocks. These values are included in the canonical AAD and covered by the owner’s Ed25519 signature.

For each document, the recipient stores the highest authenticated version and its corresponding Revision ID and protected-object digest. A version lower than the stored version is rejected as stale. The same version with a different Revision ID or protected-object digest is rejected as a conflicting object.

Each retrieval request includes a fresh random 16-byte challenge inside an authenticated session. The corresponding response binds the session identifier, request challenge, document identifier, returned version, and digest of the protected document object. A response containing an unexpected or previously consumed challenge, an incorrect document identifier, or a mismatched digest is rejected.

Freshness protection does not make an old valid object cryptographically invalid. It detects that the object is stale by comparing its authenticated version and request context with trusted client state.




10. Proposed Protected-Object Format — Section 7.6

The protected document object will contain the following fields in canonical order:

* Protocol Version
* Object Type
* Algorithm Identifiers
* Document ID: 16 bytes
* Document Version: unsigned 64-bit integer
* Revision ID: 16 bytes
* Owner Identity: length-prefixed canonical UTF-8 username
* Creation Timestamp: optional unsigned 64-bit integer
* AES-GCM Nonce: 12 bytes
* Ciphertext Length: unsigned 64-bit integer
* Ciphertext: variable length
* AES-GCM Authentication Tag: 16 bytes
* Owner Ed25519 Signature: 64 bytes

The recipient-specific wrapped-key object additionally contains:

* Sender and Recipient Identities
* Session ID: 16 bytes
* Request Challenge: 16 bytes
* Sender Ephemeral X25519 Public Key: 32 bytes
* Recipient Ephemeral X25519 Public Key: 32 bytes
* Wrapping Nonce: 12 bytes
* Wrapped DMK: 16 bytes
* Wrapping Authentication Tag: 16 bytes
* Sender Ed25519 Signature: 64 bytes

Every integer will use one documented byte order. Variable-length fields will be length-prefixed, and the parser will reject duplicate, missing, unknown critical, truncated, oversized, or trailing fields. The exact maximum username and document sizes and the username canonicalization rules must be fixed during implementation and then documented consistently in the code, tests, report, and presentation.


11. Key Generation, Storage, Rotation, and Revocation

All DMKs, nonces, challenges, revision identifiers, and ephemeral private keys must be generated using the operating system’s cryptographically secure random-number generator.

Long-term Ed25519 private keys must be stored encrypted at rest under a key derived from the user’s password. Long-term public keys and verified username-to-key bindings may be stored in cleartext but must be protected against unauthorized modification. DMKs must not be stored by the untrusted server in plaintext.

A new DMK must be generated for a new document and may also be generated when access membership changes or when compromise is suspected. Long-term identity-key rotation requires explicit user action, a signed transition when the old private key is still available, and renewed verification by contacts. If compromise is suspected, contacts must be warned and must verify the replacement key through the independent channel.

Revocation prevents access to future revisions and future DMKs. It cannot revoke plaintext or keys that a recipient already obtained.

12. Security and Correctness Testing Plan — Sections 8 and 9

The implementation will be tested using official known-answer or interoperability vectors where available for AES-GCM, X25519, Ed25519, HKDF-SHA-256, and the selected password KDF.

The test suite will include:

* Successful encryption, decryption, sharing, and retrieval.
* Empty, small, binary, and maximum-supported documents.
* Modification of every authenticated header field.
* Modification, truncation, extension, and replacement of ciphertext.
* Modification of AES-GCM and wrapping authentication tags.
* Modified and malformed Ed25519 signatures.
* Malformed, wrong-length, and all-zero X25519 inputs.
* Reused or malformed nonces.
* Wrong sender, recipient, document, version, or algorithm identifier.
* Replayed old document versions and repeated request challenges.
* Same version with a conflicting Revision ID or digest.
* Corrupted, truncated, duplicated, reordered, oversized, and trailing object fields.
* Incorrect passwords, unknown usernames, and timing measurements for the real-user and dummy-user authentication paths.
* Crash and restart scenarios affecting nonce and freshness state.
* Cross-client tests to confirm identical canonical serialization and verification-code calculation.

Every negative test must confirm that the object is rejected, no unauthenticated plaintext is released, and no trusted client state is updated.
