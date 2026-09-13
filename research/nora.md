 Document Confidentiality and Integrity

- My Part Must Protect:

This part contains two main aspects that must be protected:

1. Plaintext protection: The document’s plaintext must be encrypted so that it becomes unreadable to anyone who is not authorized to access it. Even the server that stores the encrypted document must not be able to read its contents. This provides what is known as confidentiality.
2. Document and metadata protection: The recipient must be able to verify that neither the encrypted document nor its metadata has been modified. Metadata is the descriptive information associated with the document, such as the file name, type, size, timestamp, owner, and document ID. Metadata binding means cryptographically linking this information to its corresponding document. Therefore, changing any metadata field or attaching the metadata to a different document causes the verification process to fail.

My responsibilities include:

- Ensuring that the server cannot learn or read the document’s plaintext.
- Detecting any modification made to the encrypted document.
- Cryptographically binding the metadata to the correct document so that it cannot be modified or transferred to another document without detection.
- Ensuring that the recipient’s client rejects the entire document if verification fails or if any tampering is detected.
