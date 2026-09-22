# Storage helpers for encrypted SecureVault documents.

from pathlib import Path

from document_security.constants import (
    DOCUMENT_ID_BYTES,
    REVISION_ID_BYTES,
)


STORAGE_DIRECTORY = Path(
    "server_storage/documents"
)


def build_document_path(
    document_id: bytes,
    revision_id: bytes,
) -> Path | None:
    # Validate the document ID.
    if not isinstance(document_id, bytes):
        return None

    if len(document_id) != DOCUMENT_ID_BYTES:
        return None

    # Validate the revision ID.
    if not isinstance(revision_id, bytes):
        return None

    if len(revision_id) != REVISION_ID_BYTES:
        return None

    document_directory = (
        STORAGE_DIRECTORY / document_id.hex()
    )

    document_filename = (
        revision_id.hex() + ".bin"
    )

    return (
        document_directory / document_filename
    )


def store_protected_document(
    document_id: bytes,
    revision_id: bytes,
    protected_document: bytes,
) -> bool:
    # Store an encrypted document without overwriting a revision.

    if not isinstance(protected_document, bytes):
        return False

    document_path = build_document_path(
        document_id=document_id,
        revision_id=revision_id,
    )

    if document_path is None:
        return False

    try:
        document_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        # "xb" creates a new file and rejects an existing revision.
        with document_path.open("xb") as file:
            file.write(protected_document)

        return True

    except (OSError, FileExistsError):
        return False


def load_protected_document(
    document_id: bytes,
    revision_id: bytes,
) -> bytes | None:
    # Load an encrypted document revision.

    document_path = build_document_path(
        document_id=document_id,
        revision_id=revision_id,
    )

    if document_path is None:
        return None

    try:
        return document_path.read_bytes()

    except OSError:
        return None