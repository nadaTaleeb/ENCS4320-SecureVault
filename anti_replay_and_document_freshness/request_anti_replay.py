import os
import json
import time
import secrets
STATE_FILE = "anti_replay/replay_state.json"
DEFAULT_TIME_WINDOW = 300
CHALLENGE_SIZE = 32
# How long, in seconds, an unused challenge stays valid
CHALLENGE_EXPIRY_SECONDS = 60

def normalize_sender(sender):
    if type(sender) != str:
        return None
    sender = sender.strip().lower()
    if sender == "":
        return None
    return sender


def load_replay_state():
    if not os.path.exists(STATE_FILE):
        return {}
    try:
        with open(STATE_FILE, "r") as file:
            state = json.load(file)
    except (OSError, json.JSONDecodeError):
        return None
    if type(state) != dict:
        return None
    return state


def save_replay_state(state):
    if type(state) != dict:
        return False
    try:
        state_dir = os.path.dirname(STATE_FILE)
        if state_dir != "":
            os.makedirs(state_dir, exist_ok=True)
        temp_file = STATE_FILE + ".tmp"
        with open(temp_file, "w") as file:
            json.dump(state, file)
        os.replace(temp_file, STATE_FILE)
        return True
    except OSError:
        return False


def get_last_seen(sender):
    sender = normalize_sender(sender)
    if sender is None:
        return None
    state = load_replay_state()
    if state is None:
        return None
    if sender not in state:
        return None
    if "last_sequence" not in state[sender]:
        return None
    return state[sender]["last_sequence"]


def check_sequence(sender, sequence_number):
    sender = normalize_sender(sender)
    if sender is None:
        return False
    if type(sequence_number) != int:
        return False
    if sequence_number <= 0:
        return False
    state = load_replay_state()
    if state is None:
        return False
    if sender not in state:
        return True
    if "last_sequence" not in state[sender]:
        return True
    last_sequence = state[sender]["last_sequence"]
    if type(last_sequence) != int:
        return False
    if sequence_number <= last_sequence:
        return False
    return True


def check_timestamp(timestamp, current_time=None, time_window=DEFAULT_TIME_WINDOW):
    if type(timestamp) != int and type(timestamp) != float:
        return False
    if timestamp < 0:
        return False
    if type(time_window) != int and type(time_window) != float:
        return False
    if time_window <= 0:
        return False
    if current_time is None:
        current_time = time.time()
    if type(current_time) != int and type(current_time) != float:
        return False
    if timestamp < current_time - time_window:
        return False
    if timestamp > current_time + time_window:
        return False
    return True


def generate_challenge():
    challenge = secrets.token_hex(CHALLENGE_SIZE)
    return challenge

def create_challenge(sender, challenges):
    sender = normalize_sender(sender)
    if sender is None:
        return None
    if type(challenges) != dict:
        return None
    challenge = generate_challenge()
    # We also store when the challenge was created, so check_challenge
    # can reject it once it has been sitting unused for too long
    challenges[sender] = {"value": challenge,"created_at": time.time()}
    return challenge


def check_challenge(sender, challenge, challenges, current_time=None):
    sender = normalize_sender(sender)
    if sender is None:
        return False
    if type(challenge) != str:
        return False
    if challenge == "":
        return False
    if type(challenges) != dict:
        return False
    if sender not in challenges:
        return False
    entry = challenges[sender]
    if type(entry) != dict or "value" not in entry or "created_at" not in entry:
        return False
    if current_time is None:
        current_time = time.time()

    created_at = entry["created_at"]

    if type(created_at) != int and type(created_at) != float:
        return False

    # A challenge that has sat unused too long is no longer valid.
    if current_time - created_at > CHALLENGE_EXPIRY_SECONDS:
        return False

    expected_challenge = entry["value"]
    if not secrets.compare_digest(challenge, expected_challenge):
        return False
    return True


def consume_challenge(sender, challenge, challenges):
    if not check_challenge(sender, challenge, challenges):
        return False

    sender = normalize_sender(sender)
    del challenges[sender]
    return True


def check_freshness(sender, sequence_number, timestamp, current_time=None, time_window=DEFAULT_TIME_WINDOW):
    if not check_timestamp(timestamp, current_time, time_window):
        return False
    if not check_sequence(sender, sequence_number):
        return False
    return True


def commit_sequence(sender, sequence_number):
    sender = normalize_sender(sender)
    if sender is None:
        return False
    if type(sequence_number) != int:
        return False
    if sequence_number <= 0:
        return False
    state = load_replay_state()
    if state is None:
        return False
    if sender in state:
        if "last_sequence" in state[sender]:
            last_sequence = state[sender]["last_sequence"]
            if type(last_sequence) != int:
                return False
            if sequence_number <= last_sequence:
                return False
    if sender not in state:
        state[sender] = {}
    state[sender]["last_sequence"] = sequence_number
    return save_replay_state(state)


def reset_replay_state():
    if os.path.exists(STATE_FILE):
        try:
            os.remove(STATE_FILE)
        except OSError:
            return False
    temp_file = STATE_FILE + ".tmp"
    if os.path.exists(temp_file):
        try:
            os.remove(temp_file)
        except OSError:
            return False
    return True

def verify_request(sender,sequence_number,timestamp,challenge=None,challenges=None,current_time=None,time_window=DEFAULT_TIME_WINDOW):

    #check the timestamp and sequence number.
    if not check_freshness(sender,sequence_number,timestamp,current_time,time_window):
        return False, "Request rejected"

    if challenge is not None:
        if challenges is None:
            return False, "Request rejected"

        if not check_challenge(sender,challenge,challenges,current_time):
            return False, "Request rejected"

    return True, "Request accepted"

def accept_request(sender,sequence_number,challenge=None,challenges=None):

    # If a challenge was used we check it before changing the replay state
    if challenge is not None:
        if challenges is None:
            return False

        if not check_challenge(sender,challenge,challenges):
            return False

    if not commit_sequence(sender, sequence_number):
        return False

    # A challenge can only be used once.
    if challenge is not None:
        if not consume_challenge( sender, challenge, challenges):
            return False

    return True