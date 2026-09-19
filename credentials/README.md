# Credentials and Authentication

This directory contains the cryptographic components used for credential protection and authentication in SecureVault.

Our password-protection construction is developed incrementally. Each cryptographic component is verified independently before it is used as a building block for the next component.

The main construction follows this hierarchy:

SHA-256
   ↓
HMAC-SHA-256
   ↓
PBKDF2-HMAC-SHA-256
   ↓
Credential Protection and Authentication


## SHA-256

SHA-256 is the hash function used as the foundation of our password-protection construction. It is used by HMAC-SHA-256, which in turn is used by PBKDF2.

The SHA-256 component was verified using known test values and additional test cases before being used by HMAC-SHA-256.


## HMAC-SHA-256

HMAC-SHA-256 uses SHA-256 to provide the pseudorandom function required by PBKDF2.

It was verified independently before being integrated into PBKDF2-HMAC-SHA-256.


## PBKDF2-HMAC-SHA-256

PBKDF2-HMAC-SHA-256 is the password-based key derivation function selected for SecureVault. It combines the user's password with a unique salt and repeatedly applies HMAC-SHA-256.

The derived value will be used as part of SecureVault's credential-protection and authentication process. A random 16-byte salt will be generated for each user.


## PBKDF2 Iteration Count

The PBKDF2 iteration count controls the computational cost of password-based key derivation. Higher iteration counts increase the cost of password guessing, but also increase the time required for legitimate authentication operations.

We benchmarked our PBKDF2-HMAC-SHA-256 implementation using different iteration counts. Based on the measured execution times, we selected **2,000 iterations** for SecureVault. This produced an average execution time of approximately **1.14 seconds** on our test environment.

This value was selected specifically for our project implementation and should not be interpreted as a general security recommendation for PBKDF2.


## Use in SecureVault

These components will support the credential and authentication functionality of SecureVault. During Sign-Up, a unique salt will be generated and PBKDF2-HMAC-SHA-256 will be applied to the user's password. During Login, the stored salt and iteration count will be used with the entered password to derive the corresponding value for authentication.

The password-derived material will also be used as the basis for protecting the user's private key at rest, with appropriate key separation.

## Username Handling Policy 
We normalize the username to be case-insensitive (applying strip() and lower() before any validation or storage) for two main reasons:

**- Preventing account ambiguity:** Without this normalization, the system would treat "Nada", "nada", and "NADA" as three completely different accounts. This creates two problems:

A legitimate user could fail to log in simply because they typed their username with different capitalization than when they originally registered.
It becomes possible to create visually similar but distinct accounts (e.g., "Admin" and "admin"), which could cause confusion or be exploited if any part of the system has logic tied to a specific username.
**-Matching real-world production practice:** This isn't a feature we invented — it's the standard approach used by most production systems (GitHub, most email-based login systems, Windows accounts, etc.), because it improves user experience and reduces login failures caused by users forgetting the exact capitalization they used.

Important note: This is a design decision related to user experience and logical account integrity, not part of the core cryptographic security (like the salt or PBKDF2 key derivation).

## Verification

The `verification_tests` directory contains tests used to verify the cryptographic components independently.

The verification covers:

- SHA-256 correctness
- HMAC-SHA-256 correctness
- PBKDF2-HMAC-SHA-256 correctness
- Different salt behavior
- Different derived-key lengths
- Invalid PBKDF2 parameters
- PBKDF2 execution-time benchmarking