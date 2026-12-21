"""Dashboard authentication: scrypt password check, server-side sessions, login throttling, roles."""
import hashlib
import hmac
import logging
import os
import secrets
import time

log = logging.getLogger("shadowtrap")

COOKIE_NAME = "st_session"
SESSION_TTL = 8 * 60 * 60
MAX_FAILURES, LOCKOUT = 5, 300


class Auth:
    def __init__(self, settings):
        password = settings.admin_password
        if not password:
            password = secrets.token_urlsafe(16)
            print(f"DASHBOARD_PASSWORD is not set. Temporary password for '{settings.admin_user}': {password}", flush=True)
        elif len(password) < 12:
            log.warning("DASHBOARD_PASSWORD is shorter than 12 characters")
        self.users = {settings.admin_user: (*self._hash(password), "admin")}
        if settings.viewer_password:
            self.users[settings.viewer_user] = (*self._hash(settings.viewer_password), "viewer")
        self.sessions = {}   # token -> (user, role, expires)
        self.failures = {}   # ip -> [times]

    @staticmethod
    def _hash(password, salt=None):
        salt = salt or os.urandom(16)
        return salt, hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)

    def locked(self, ip):
        recent = [t for t in self.failures.get(ip, []) if t > time.time() - LOCKOUT]
        self.failures[ip] = recent
        return len(recent) >= MAX_FAILURES

    def login(self, ip, username, password):
        """Returns a session token, or None for bad credentials."""
        salt, expected, role = self.users.get(username, (b"0" * 16, b"", None))
        _, actual = self._hash(password, salt)
        if role is None or not hmac.compare_digest(actual, expected):
            if len(self.failures) > 10000:
                self.failures.clear()
            self.failures.setdefault(ip, []).append(time.time())
            return None
        now = time.time()
        self.sessions = {t: v for t, v in self.sessions.items() if v[2] > now}
        self.failures.pop(ip, None)
        token = secrets.token_urlsafe(32)
        self.sessions[token] = (username, role, now + SESSION_TTL)
        return token

    def user(self, connection):
        """(name, role) for an HTTP request or WebSocket, else None."""
        entry = self.sessions.get(connection.cookies.get(COOKIE_NAME))
        if not entry or entry[2] <= time.time():
            return None
        return entry[0], entry[1]

    def logout(self, connection):
        self.sessions.pop(connection.cookies.get(COOKIE_NAME), None)
