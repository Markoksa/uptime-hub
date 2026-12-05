import asyncio
import hashlib
import hmac
import ipaddress
import os
import secrets
import socket
import time
from urllib.parse import urlsplit

LOGIN_WINDOW = 15 * 60
LOGIN_MAX_FAILURES = 5


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt, digest = stored.split("$")
        candidate = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1)
    except ValueError:
        return False
    return hmac.compare_digest(candidate.hex(), digest)


def new_csrf_token() -> str:
    return secrets.token_urlsafe(24)


def too_many_logins(conn, key: str, now: float | None = None) -> bool:
    now = now or time.time()
    row = conn.execute("SELECT COUNT(*) FROM login_attempts WHERE key=? AND ts>?", (key, now - LOGIN_WINDOW)).fetchone()
    return row[0] >= LOGIN_MAX_FAILURES


def record_login_failure(conn, key: str, now: float | None = None) -> None:
    conn.execute("INSERT INTO login_attempts (key, ts) VALUES (?, ?)", (key, now or time.time()))
    conn.commit()


def clear_login_failures(conn, key: str) -> None:
    conn.execute("DELETE FROM login_attempts WHERE key=?", (key,))
    conn.commit()


def _is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    return ip.is_global


async def target_error(url: str, allow_private: bool) -> str | None:
    """Return a reason the URL must not be monitored, or None. Blocks internal addresses (SSRF)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return "URL must start with http:// or https://"
    if allow_private:
        return None
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(parts.hostname, parts.port or 80, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return "Host name does not resolve"
    if not infos or not all(_is_public(info[4][0]) for info in infos):
        return "Private and internal addresses cannot be monitored"
    return None
