# Credentials and Authentication

This directory contains the cryptographic components used for credential
protection and authentication in SecureVault.

Our password-protection construction is developed incrementally. Each
cryptographic component is implemented and verified independently before
it is used as a building block for the next component.

The main construction follows this hierarchy:

```text
SHA-256
   ↓
HMAC-SHA-256
   ↓
PBKDF2-HMAC-SHA-256
   ↓
Credential Protection and Authentication