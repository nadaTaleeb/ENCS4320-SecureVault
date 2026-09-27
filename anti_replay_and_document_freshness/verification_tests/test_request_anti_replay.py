# Tests for request anti-replay protection.
import sys
import os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import request_anti_replay as replay

def configure_test_state_file(tmp_path, monkeypatch):
    state_file = tmp_path / "replay_state.json"
    monkeypatch.setattr(replay, "STATE_FILE", str(state_file))


def test_new_sequence_is_accepted(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    assert replay.check_sequence("nada", 1)


def test_committed_sequence_is_stored(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    committed = replay.commit_sequence("nada", 1)

    assert committed
    assert replay.get_last_seen("nada") == 1


def test_duplicate_sequence_is_rejected(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    replay.commit_sequence("nada", 5)

    assert not replay.check_sequence("nada", 5)


def test_older_sequence_is_rejected(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    replay.commit_sequence("nada", 5)

    assert not replay.check_sequence("nada", 4)


def test_newer_sequence_is_accepted(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    replay.commit_sequence("nada", 5)

    assert replay.check_sequence("nada", 6)


def test_separate_senders_have_separate_sequences(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    replay.commit_sequence("nada", 5)

    assert replay.check_sequence("noura", 1)


def test_invalid_sequence_is_rejected(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    assert not replay.check_sequence("nada", 0)
    assert not replay.check_sequence("nada", -1)
    assert not replay.check_sequence("nada", "1")


def test_current_timestamp_is_accepted():
    assert replay.check_timestamp(1000, current_time=1000)


def test_old_timestamp_is_rejected():
    assert not replay.check_timestamp(600, current_time=1000, time_window=300)


def test_future_timestamp_is_rejected():
    assert not replay.check_timestamp(1400, current_time=1000, time_window=300)


def test_invalid_timestamp_is_rejected():
    assert not replay.check_timestamp("1000", current_time=1000)


def test_challenge_is_created():
    challenges = {}

    challenge = replay.create_challenge("nada", challenges)

    assert challenge is not None
    assert "nada" in challenges
    assert challenges["nada"]["value"] == challenge


def test_correct_challenge_is_accepted():
    challenges = {}

    challenge = replay.create_challenge("nada", challenges)

    assert replay.check_challenge("nada", challenge, challenges)


def test_wrong_challenge_is_rejected():
    challenges = {}

    replay.create_challenge("nada", challenges)

    assert not replay.check_challenge("nada", "wrong_challenge", challenges)


def test_challenge_cannot_be_used_by_another_sender():
    challenges = {}

    challenge = replay.create_challenge("nada", challenges)

    assert not replay.check_challenge("noura", challenge, challenges)


def test_expired_challenge_is_rejected():
    challenges = {}

    challenge = replay.create_challenge("nada", challenges)
    created_at = challenges["nada"]["created_at"]
    expired_time = created_at + replay.CHALLENGE_EXPIRY_SECONDS + 1

    assert not replay.check_challenge("nada", challenge, challenges, current_time=expired_time)


def test_consumed_challenge_cannot_be_reused():
    challenges = {}

    challenge = replay.create_challenge("nada", challenges)

    assert replay.consume_challenge("nada", challenge, challenges)
    assert not replay.check_challenge("nada", challenge, challenges)


def test_verify_request_accepts_fresh_request(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    accepted, message = replay.verify_request("nada", 1, 1000, current_time=1000)

    assert accepted
    assert message == "Request accepted"


def test_verify_request_rejects_replayed_request(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    replay.commit_sequence("nada", 5)

    accepted, message = replay.verify_request("nada", 5, 1000, current_time=1000)

    assert not accepted
    assert message == "Request rejected"


def test_verify_request_does_not_commit_sequence(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    accepted, message = replay.verify_request("nada", 1, 1000, current_time=1000)

    assert accepted
    assert message == "Request accepted"
    assert replay.get_last_seen("nada") is None


def test_accept_request_commits_sequence(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    assert replay.accept_request("nada", 1)
    assert replay.get_last_seen("nada") == 1


def test_accept_request_consumes_challenge(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    challenges = {}
    challenge = replay.create_challenge("nada", challenges)

    assert replay.accept_request("nada", 1, challenge, challenges)
    assert "nada" not in challenges
    assert replay.get_last_seen("nada") == 1


def test_state_persists_after_commit(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    replay.commit_sequence("nada", 7)

    assert replay.get_last_seen("nada") == 7


def test_corrupted_state_is_rejected(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    with open(replay.STATE_FILE, "w") as file:
        file.write("invalid json")

    assert not replay.check_sequence("nada", 1)


def test_sender_is_normalized(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    replay.commit_sequence("  NADA  ", 5)

    assert replay.get_last_seen("nada") == 5


def test_reset_removes_replay_state(tmp_path, monkeypatch):
    configure_test_state_file(tmp_path, monkeypatch)

    replay.commit_sequence("nada", 5)

    assert replay.reset_replay_state()
    assert replay.get_last_seen("nada") is None