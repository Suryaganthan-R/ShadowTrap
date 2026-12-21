"""Dashboard authentication: password check and server-side sessions."""
import hmac
import os
import secrets
import time

from dotenv import load_dotenv
from fastapi import HTTPException
from starlette.requests import HTTPConnection

from core.logger import logger

load_dotenv()

COOKIE_NAME = "shadow_session"
SESSION_TTL = 8 * 60 * 60  # seconds

PASSWORD = os.getenv("DASHBOARD_PASSWORD")
if not PASSWORD:
    PASSWORD = secrets.token_urlsafe(16)
    logger.warning("DASHBOARD_PASSWORD is not set; generated a temporary one (see console).")
    print(f"DASHBOARD_PASSWORD is not set. Temporary dashboard password: {PASSWORD}", flush=True)

_sessions = {}  # token -> expiry time; a restart logs everyone out


def check_password(candidate) -> bool:
    if not isinstance(candidate, str):
        return False
    return hmac.compare_digest(candidate.encode(), PASSWORD.encode())


def create_session() -> str:
    now = time.time()
    for token, expires in list(_sessions.items()):
        if expires <= now:
            del _sessions[token]

    token = secrets.token_urlsafe(32)
    _sessions[token] = now + SESSION_TTL
    return token


def is_authenticated(connection: HTTPConnection) -> bool:
    """Works for both HTTP requests and WebSockets."""
    token = connection.cookies.get(COOKIE_NAME)
    return _sessions.get(token, 0) > time.time()


def verify_auth(request: HTTPConnection):
    if not is_authenticated(request):
        raise HTTPException(status_code=401, detail="Unauthorized")
    return True
