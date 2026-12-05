import asyncio
import socket
import ssl
import time
from urllib.parse import urlsplit


def _expiry(host: str, port: int, timeout: float, ca_file: str | None) -> float:
    ctx = ssl.create_default_context(cafile=ca_file)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])


async def days_left(url: str, timeout: float = 8, ca_file: str | None = None) -> int | None:
    """Whole days until the TLS certificate of an https URL expires, or None if it cannot be read.

    A certificate that does not verify returns None: the normal HTTP check already reports that as DOWN.
    """
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        return None
    try:
        expires = await asyncio.to_thread(_expiry, parts.hostname, parts.port or 443, timeout, ca_file)
    except (OSError, ssl.SSLError, KeyError):
        return None
    return int((expires - time.time()) // 86400)
