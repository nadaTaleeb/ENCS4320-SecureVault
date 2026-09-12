
### Final Decision
---  

### PBKDF2-HMAC-SHA-256 as our password-protection 

We decided to use **PBKDF2-HMAC-SHA-256** for password protection in SecureVault. PBKDF2 was selected because it provides a good balance between security, implementation simplicity and testability. It is based on HMAC and hash-function, It is a standardized and widely studied password-based key derivation function, making it a reliable choice for protecting stored credentials.

Although PBKDF2 is not memory-hard and therefore provides less resistance to large-scale GPU-based password guessing than scrypt or Argon2, those alternatives introduce significantly greater implementation and testing complexity. We also rejected bcrypt because it would require additional Blowfish-based implementation, and we rejected a custom KDF because it would lack the same level of standardization and independent analysis. Therefore, we selected **PBKDF2-HMAC-SHA-256** as the most practical and reliable choice for SecureVault.

---

###  Dummy KDF Computation

We chose the **dummy KDF computation** to prevent username enumeration through login timing differences. Without this protection, a login attempt for a nonexistent username could return much faster because no password verification KDF would be performed, while an attempt using a valid username with an incorrect password would require the full PBKDF2-HMAC-SHA-256 computation. An attacker could repeatedly measure this timing difference to determine which usernames correspond to real accounts, even if both cases return the same error message.

To prevent this leakage, when a username does not exist, our server will still perform a PBKDF2-HMAC-SHA-256 dummy computation using fixed dummy credential data and the same KDF parameters used for normal password verification. Therefore, both a nonexistent username and an incorrect password require approximately the same expensive KDF computation before the server returns a response. In both cases, the server will also return the same generic error message, such as "Invalid username or password", so neither the response content nor the main KDF timing difference reveals whether the account exists.

We selected this approach because it directly addresses the largest and most easily measurable timing difference in the login process while adding only one bounded KDF computation for failed attempts involving nonexistent usernames. This provides a simple and practical defense against username enumeration and helps satisfy SecureVault's requirement that failed login attempts must not reveal account existence through either the response message or its execution time.

---

###  Plaintext Protection & Confidentiality

**Chosen Construction**: **AES-GCM** (Advanced Encryption Standard in Galois/Counter Mode) with a 256-bit key and a 96-bit nonce.

**Justification:** AES-GCM provides authenticated encryption with associated data (AEAD) in a single standardized primitive, simultaneously guaranteeing confidentiality for the document plaintext and ciphertext integrity. It ensures that the central storage server remains entirely "honest-but-curious," seeing only encrypted bytes without ever learning or accessing the plaintext contents.

**Rejected Alternatives:** *AES-CCM:* Rejected due to its sequential CBC-MAC structure (which prevents parallelization) and restrictive nonce-length vs. file-size trade-offs.

**ChaCha20-Poly1305:** While excellent for software-only performance, AES-GCM was selected to leverage hardware-accelerated instruction sets (AES-NI) typically available on modern target lab architectures.

**Manual Encrypt-then-MAC (AES-CTR + HMAC-SHA-256):** Rejected because managing two independent keys ($K_{enc}$ and $K_{mac}$), precise canonical formatting, and composition introduce higher implementation risk and complexity.

---

###  Document and Metadata Protection (Metadata Binding)

**Chosen Approach:** Split metadata into two categories:
-Cleartext Metadata (Authenticated via AAD):* Non-sensitive descriptive fields such as the Document ID, owner, version, timestamp, and algorithm ID are included as Additional Authenticated Data (AAD).

-Encrypted Metadata:* Sensitive descriptive fields such as the original file name, file type, and plaintext size are placed inside the encrypted payload.

**Justification:** Including metadata as AAD cryptographically binds it to the ciphertext, ensuring that any unauthorized tampering, field modification, or transfer of metadata to a different document immediately causes authentication tag verification to fail. Encrypting sensitive metadata prevents the server from viewing private descriptive file properties.

---

### Key Design & Envelope Encryption

**Chosen Design:** A unique, randomly generated *Per-Document Master Key* combined with *Envelope Encryption*.

**Justification:** The heavy document payload is encrypted only once with its own master key. Individual recipient access is managed by wrapping (encrypting) this master key separately using each recipient's public key. This isolates documents so that the compromise of one document's key does not affect others, and it avoids re-encrypting the entire file when sharing or revoking access.

--- 

###  Fail-Closed Policy

**Chosen Policy:** Strict *Fail-Closed* execution model combined with constant-time verification.

**Justification:** If any validation check fails—whether it is an invalid AEAD tag, mismatched metadata binding, bad signature, or stale freshness value—the recipient client immediately aborts processing, drops all buffers, and refuses to expose any plaintext. Generic, uniform error messages are returned to prevent leaking structural diagnostic information to potential attackers.

---

### Key agreement Vs Key transport:

Key agreement and particularly ECDH were chosen because they can offer protection against man-in-the-middle (MitM) attacks and offer perfect forward secrecy (PFS) due to the involvement and authentication of both parties. ECDH would offer smaller keys and better efficiency. In constrained environments, that can mean lower bandwidth, less CPU cost, and faster handshakes. protocols don’t actively involve both parties, creating a higher risk of attack. 

---

### Digital Signature:

ECDSA vs DSA vs RSA:
**ECDSA** was chosen since it uses key smaller sizes ranging from 256 to 384 bits. Despite the smaller key size, it provides a security level equivalent to much larger RSA keys. For instance, a 256-bit ECDSA key offers comparable security to a 3072-bit RSA key. Moreover, it excels in performance, offering faster key generation and signature creation and verification. Its efficiency makes it ideal for devices with limited processing power.

---

### Curve choice chosen:
**Curve25519** was chosen for ECDH and **Ed25519** for ECDSA:
because:
1-they are resistant to implementation mistakes since it uses complete addition laws meaning there are no exception cases to be dealt with manually which makes it easy to implement.   

2- since we chose AES-128, the curve offers a similar 128 bit security level.

At 128-bit security, ECC uses 256-bit keys while finite-field DH requires 3072-bit keys (per NIST SP 800-57) — a 12× difference in key size. Signature size: 64 bytes (Ed25519) vs 384 bytes (RSA-3072), a 6× reduction.

---

### trusting a public key:

We chose a short verification derived from both parties’ keys as it is more usable and realistic than out of band fingerprint comparison and a single code would show if both parties have the correct key or not. Additionally, no third party trust is required. And unlike CA, no extra infrastructure needs to be added. And unlike trust on first time use, there is no first time use vulnerability. However, we are assuming that users will compare the code correctly and the channel they are comparing their codes over is secure.