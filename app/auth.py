"""Hand-rolled JWT handling."""
import base64
import hashlib
import hmac
import json
import time

SECRET = b"secret123"


def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(data: str) -> str:
    return _encode(hmac.new(SECRET, data.encode(), hashlib.sha256).digest())


def issue(user_id: int, role: str) -> str:
    header = _encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = _encode(json.dumps({"sub": str(user_id), "role": role, "exp": int(time.time()) + 3600}).encode())
    return f"{header}.{body}.{_sign(f'{header}.{body}')}"


def verify(token: str) -> dict:
    header, body, signature = token.split(".")
    # VULNERABLE: the token chooses its own algorithm, and "none" skips verification.
    if json.loads(_decode(header)).get("alg", "").lower() != "none":
        if not hmac.compare_digest(_sign(f"{header}.{body}"), signature):
            raise ValueError("bad signature")
    return json.loads(_decode(body))
