"""JWT handling with a maintained library."""
import os
import secrets
import time

import jwt

# Set PAYLAB_JWT_SECRET in a real deployment. The fallback is random for each run.
SECRET = os.environ.get("PAYLAB_JWT_SECRET") or secrets.token_urlsafe(48)
ALGORITHM = "HS256"


def issue(user_id: int, role: str) -> str:
    claims = {"sub": str(user_id), "role": role, "exp": int(time.time()) + 3600}
    return jwt.encode(claims, SECRET, algorithm=ALGORITHM)


def verify(token: str) -> dict:
    # The server, not the token, decides which algorithm is accepted.
    return jwt.decode(token, SECRET, algorithms=[ALGORITHM], options={"require": ["exp", "sub"]})
