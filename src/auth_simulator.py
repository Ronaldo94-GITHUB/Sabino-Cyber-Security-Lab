import hashlib
import hmac
import secrets
import time

class AuthenticationSimulator:

    ITERATIONS = 600_000
    MAX_FAILURES = 3
    LOCK_SECONDS = 60

    def __init__(self, clock=time.monotonic):
        self.users = {}
        self.events = []
        self.clock = clock

    def _hash(self, password, salt):
        return hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            self.ITERATIONS,
        )

    def _event(self, username, status):
        self.events.append({
            "username": username,
            "status": status,
        })

    def register(self, username, password):
        if username in self.users:
            raise ValueError("USER_ALREADY_EXISTS")

        if len(password) < 12:
            raise ValueError("PASSWORD_TOO_SHORT")

        salt = secrets.token_bytes(16)

        self.users[username] = {
            "salt": salt,
            "hash": self._hash(password, salt),
            "failures": 0,
            "locked_until": 0,
        }

        self._event(username, "REGISTERED")

    def authenticate(self, username, password):
        user = self.users.get(username)

        if user is None:
            self._event(username, "DENIED")
            return False

        now = self.clock()

        if now < user["locked_until"]:
            self._event(username, "LOCKED")
            return False

        if user["locked_until"] > 0:
            user["locked_until"] = 0
            user["failures"] = 0

        candidate = self._hash(
            password, user["salt"]
        )

        if hmac.compare_digest(candidate, user["hash"]):
            user["failures"] = 0
            self._event(username, "SUCCESS")
            return True

        user["failures"] += 1

        if user["failures"] >= self.MAX_FAILURES:
            user["locked_until"] = (
                now + self.LOCK_SECONDS
            )
            self._event(username, "LOCK_ACTIVATED")
        else:
            self._event(username, "DENIED")

        return False

    def audit_summary(self):
        summary = {}

        for event in self.events:
            status = event["status"]
            summary[status] = summary.get(status, 0) + 1

        return summary
