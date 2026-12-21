"""Optional retrieval of attacker-referenced payloads (FETCH_PAYLOADS=true).

The URL is attacker-controlled, so: http/https only, public addresses only, the
connection is pinned to the address that was checked, redirects are not followed,
size and time are capped, and the content is only ever stored, never run.
"""
import asyncio
import http.client
import logging
import socket
import ssl
from urllib.parse import urlsplit

from .integrations import is_public

log = logging.getLogger("shadowtrap")


def resolve_public(host, port):
    addresses = {info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    if not addresses or not all(is_public(a) for a in addresses):
        raise ValueError("destination is not a public address")
    return sorted(addresses)[0]


def _download(url, limit):
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("unsupported URL")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    address = resolve_public(parts.hostname, port)
    raw = socket.create_connection((address, port), timeout=10)
    try:
        if parts.scheme == "https":
            raw = ssl.create_default_context().wrap_socket(raw, server_hostname=parts.hostname)
        conn = http.client.HTTPConnection(parts.hostname, port, timeout=10)
        conn.sock = raw
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        conn.request("GET", target, headers={"User-Agent": "Wget/1.21.2", "Connection": "close"})
        response = conn.getresponse()
        if response.status != 200:
            return None
        chunks, size = [], 0
        while size < limit:
            chunk = response.read(min(65536, limit - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return b"".join(chunks) or None
    finally:
        raw.close()


async def fetch(url, limit):
    try:
        return await asyncio.wait_for(asyncio.to_thread(_download, url, limit), 30)
    except Exception as exc:
        log.info("payload fetch failed for %s: %s", url, exc)
        return None
