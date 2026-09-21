# Persistent freshness protection for document revisions.

import json
import os

from document_security.constants import (
    DOCUMENT_ID_BYTES,
    REVISION_ID_BYTES,
)


STATE_FILE = (
    "anti_replay/document_freshness_state.json"
)

MAXIMUM_UINT64 = (1 << 64) - 1


def normalize_document_id(
    document_id: bytes,
) -> str | None:
    # Convert a valid binary document ID into a JSON-safe key.
    if not isinstance(document_id, bytes):
        return None

    if len(document_id) != DOCUMENT_ID_BYTES:
        return None

    return document_id.hex()


def validate_revision_id(
    revision_id: bytes,
) -> bool:
    # Check that the revision ID has the required size.
    if not isinstance(revision_id, bytes):
        return False

    if len(revision_id) != REVISION_ID_BYTES:
        return False

    return True


def validate_uint64(value: int) -> bool:
    # Check that a value fits inside an unsigned 64-bit integer.
    if type(value) is not int:
        return False

    if value < 0:
        return False

    if value > MAXIMUM_UINT64:
        return False

    return True


def load_document_freshness_state() -> dict | None:
    # Load the latest accepted state for every document.
    if not os.path.exists(STATE_FILE):
        return {}

    try:
        with open(
            STATE_FILE,
            "r",
            encoding="utf-8",
        ) as file:
            state = json.load(file)
    except (OSError, json.JSONDecodeError):
        return None

    if not isinstance(state, dict):
        return None

    return state


def save_document_freshness_state(
    state: dict,
) -> bool:
    # Save state atomically using a temporary file.
    if not isinstance(state, dict):
        return False

    try:
        state_directory = os.path.dirname(
            STATE_FILE
        )

        if state_directory != "":
            os.makedirs(
                state_directory,
                exist_ok=True,
            )

        temporary_file = STATE_FILE + ".tmp"

        with open(
            temporary_file,
            "w",
            encoding="utf-8",
        ) as file:
            json.dump(
                state,
                file,
                sort_keys=True,
            )

        os.replace(
            temporary_file,
            STATE_FILE,
        )

        return True

    except OSError:
        return False


def get_latest_document_state(
    document_id: bytes,
) -> dict | None:
    # Return the latest stored state for one document.
    document_key = normalize_document_id(
        document_id
    )

    if document_key is None:
        return None

    state = load_document_freshness_state()

    if state is None:
        return None

    if document_key not in state:
        return None

    document_state = state[document_key]

    if not isinstance(document_state, dict):
        return None

    return document_state.copy()


def check_document_freshness(
    document_id: bytes,
    document_version: int,
    revision_id: bytes,
    document_timestamp: int,
) -> bool:
    # Check freshness without changing trusted state.
    document_key = normalize_document_id(
        document_id
    )

    if document_key is None:
        return False

    if not validate_uint64(document_version):
        return False

    if not validate_revision_id(revision_id):
        return False

    if not validate_uint64(document_timestamp):
        return False

    state = load_document_freshness_state()

    if state is None:
        return False

    if document_key not in state:
        return True

    latest_state = state[document_key]

    if not isinstance(latest_state, dict):
        return False

    required_fields = (
        "latest_version",
        "latest_revision_id",
        "latest_timestamp",
    )

    for field_name in required_fields:
        if field_name not in latest_state:
            return False

    latest_version = latest_state[
        "latest_version"
    ]

    latest_revision_id = latest_state[
        "latest_revision_id"
    ]

    latest_timestamp = latest_state[
        "latest_timestamp"
    ]

    if not validate_uint64(latest_version):
        return False

    if not isinstance(
        latest_revision_id,
        str,
    ):
        return False

    if not validate_uint64(latest_timestamp):
        return False

    # Duplicate and older versions are replay attempts.
    if document_version <= latest_version:
        return False

    # Every new revision must have a different revision ID.
    if revision_id.hex() == latest_revision_id:
        return False

    # A newer version must not claim an older creation time.
    if document_timestamp < latest_timestamp:
        return False

    return True


def commit_document_freshness(
    document_id: bytes,
    document_version: int,
    revision_id: bytes,
    document_timestamp: int,
) -> bool:
    # Record freshness only after authentication succeeds.
    if not check_document_freshness(
        document_id=document_id,
        document_version=document_version,
        revision_id=revision_id,
        document_timestamp=document_timestamp,
    ):
        return False

    document_key = normalize_document_id(
        document_id
    )

    state = load_document_freshness_state()

    if document_key is None or state is None:
        return False

    state[document_key] = {
        "latest_version": document_version,
        "latest_revision_id": revision_id.hex(),
        "latest_timestamp": document_timestamp,
    }

    return save_document_freshness_state(
        state
    )


def reset_document_freshness_state() -> bool:
    # Remove freshness state for isolated tests.
    paths_to_remove = (
        STATE_FILE,
        STATE_FILE + ".tmp",
    )

    for path in paths_to_remove:
        if os.path.exists(path):
            try:
                os.remove(path)
            except OSError:
                return False

    return True