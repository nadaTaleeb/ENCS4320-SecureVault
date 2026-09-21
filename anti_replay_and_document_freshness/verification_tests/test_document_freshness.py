# Tests for persistent document freshness protection.

import anti_replay_and_document_freshness.document_freshness as freshness


def configure_test_state_file(
    tmp_path,
    monkeypatch,
):
    state_file = (
        tmp_path
        / "document_freshness_state.json"
    )

    monkeypatch.setattr(
        freshness,
        "STATE_FILE",
        str(state_file),
    )


def test_new_document_is_fresh(
    tmp_path,
    monkeypatch,
):
    configure_test_state_file(
        tmp_path,
        monkeypatch,
    )

    assert freshness.check_document_freshness(
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=1000,
    )


def test_commit_stores_latest_document_state(
    tmp_path,
    monkeypatch,
):
    configure_test_state_file(
        tmp_path,
        monkeypatch,
    )

    committed = freshness.commit_document_freshness(
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=1000,
    )

    stored_state = (
        freshness.get_latest_document_state(
            bytes(16)
        )
    )

    assert committed
    assert stored_state["latest_version"] == 1
    assert stored_state["latest_revision_id"] == (
        bytes([1] * 16).hex()
    )
    assert stored_state["latest_timestamp"] == 1000


def test_duplicate_document_version_is_rejected(
    tmp_path,
    monkeypatch,
):
    configure_test_state_file(
        tmp_path,
        monkeypatch,
    )

    freshness.commit_document_freshness(
        document_id=bytes(16),
        document_version=2,
        revision_id=bytes([1] * 16),
        document_timestamp=1000,
    )

    assert not freshness.check_document_freshness(
        document_id=bytes(16),
        document_version=2,
        revision_id=bytes([2] * 16),
        document_timestamp=1001,
    )


def test_older_document_version_is_rejected(
    tmp_path,
    monkeypatch,
):
    configure_test_state_file(
        tmp_path,
        monkeypatch,
    )

    freshness.commit_document_freshness(
        document_id=bytes(16),
        document_version=3,
        revision_id=bytes([1] * 16),
        document_timestamp=1000,
    )

    assert not freshness.check_document_freshness(
        document_id=bytes(16),
        document_version=2,
        revision_id=bytes([2] * 16),
        document_timestamp=1001,
    )


def test_newer_document_version_is_accepted(
    tmp_path,
    monkeypatch,
):
    configure_test_state_file(
        tmp_path,
        monkeypatch,
    )

    freshness.commit_document_freshness(
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=1000,
    )

    assert freshness.check_document_freshness(
        document_id=bytes(16),
        document_version=2,
        revision_id=bytes([2] * 16),
        document_timestamp=1001,
    )


def test_reused_revision_id_is_rejected(
    tmp_path,
    monkeypatch,
):
    configure_test_state_file(
        tmp_path,
        monkeypatch,
    )

    revision_id = bytes([1] * 16)

    freshness.commit_document_freshness(
        document_id=bytes(16),
        document_version=1,
        revision_id=revision_id,
        document_timestamp=1000,
    )

    assert not freshness.check_document_freshness(
        document_id=bytes(16),
        document_version=2,
        revision_id=revision_id,
        document_timestamp=1001,
    )


def test_older_document_timestamp_is_rejected(
    tmp_path,
    monkeypatch,
):
    configure_test_state_file(
        tmp_path,
        monkeypatch,
    )

    freshness.commit_document_freshness(
        document_id=bytes(16),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=1000,
    )

    assert not freshness.check_document_freshness(
        document_id=bytes(16),
        document_version=2,
        revision_id=bytes([2] * 16),
        document_timestamp=999,
    )


def test_wrong_document_id_length_is_rejected(
    tmp_path,
    monkeypatch,
):
    configure_test_state_file(
        tmp_path,
        monkeypatch,
    )

    assert not freshness.check_document_freshness(
        document_id=bytes(15),
        document_version=1,
        revision_id=bytes([1] * 16),
        document_timestamp=1000,
    )