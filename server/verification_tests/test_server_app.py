# Tests for the SecureVault Flask server.

from server.server_app import create_app


def create_test_client():
    # Create a Flask client without opening a real network port.
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_health_endpoint_returns_ok():
    client = create_test_client()

    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json() == {
        "status": "ok",
        "service": "SecureVault Server",
    }


def test_challenge_endpoint_returns_challenge():
    client = create_test_client()

    response = client.post(
        "/challenge",
        json={
            "sender": "nora",
        },
    )

    response_data = response.get_json()

    assert response.status_code == 201
    assert response_data["sender"] == "nora"
    assert response_data["expires_in_seconds"] == 60

    challenge = response_data["challenge"]

    assert isinstance(challenge, str)

    # 32 random bytes are represented by 64 hexadecimal characters.
    assert len(challenge) == 64


def test_challenge_endpoint_rejects_missing_sender():
    client = create_test_client()

    response = client.post(
        "/challenge",
        json={},
    )

    assert response.status_code == 400
    assert response.get_json() == {
        "error": "A valid sender is required",
    }


def test_challenge_endpoint_returns_fresh_challenges():
    client = create_test_client()

    first_response = client.post(
        "/challenge",
        json={
            "sender": "nora",
        },
    )

    second_response = client.post(
        "/challenge",
        json={
            "sender": "nora",
        },
    )

    first_challenge = (
        first_response.get_json()["challenge"]
    )

    second_challenge = (
        second_response.get_json()["challenge"]
    )

    assert first_challenge != second_challenge