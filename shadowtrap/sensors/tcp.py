"""Telnet, FTP and Redis honeypots (plain asyncio)."""
import asyncio
import logging
import shlex

from ..shell import Shell

log = logging.getLogger("shadowtrap")

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


async def serve(core, protocol, host, port, handler):
    """Shared accept logic: limits, session lifecycle, timeouts and cleanup."""

    async def client(reader, writer):
        ip, src_port = writer.get_extra_info("peername")[:2]
        if not core.admit(ip):
            writer.close()
            return
        session = core.session(protocol, ip, src_port)
        try:
            await asyncio.wait_for(handler(core, session, reader, writer), core.settings.session_timeout * 2)
        except (asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError, ValueError):
            pass
        except Exception:
            log.exception("%s session error", protocol)
        finally:
            session.close()
            core.release(ip)
            writer.close()

    return await asyncio.start_server(client, host, port, limit=16384)


async def send(writer, text):
    writer.write(text.encode("utf-8", "replace") if isinstance(text, str) else text)
    await writer.drain()


# ---- Telnet ----
async def telnet_line(core, reader, writer, echo):
    """Read one line, stripping telnet negotiation and echoing like a real terminal."""
    line = bytearray()

    async def byte():
        data = await asyncio.wait_for(reader.read(1), core.settings.session_timeout)
        if not data:
            raise ConnectionError
        return data[0]

    while True:
        char = await byte()
        if char == IAC:
            command = await byte()
            if command in (DO, DONT, WILL, WONT):
                await byte()
            elif command == SB:
                previous = 0
                for _ in range(256):
                    current = await byte()
                    if previous == IAC and current == SE:
                        break
                    previous = current
            continue
        if char in (13, 10):
            if char == 10 and not line and getattr(reader, "_after_cr", False):
                reader._after_cr = False
                continue
            reader._after_cr = char == 13
            if echo:
                writer.write(b"\r\n")
            return line.decode("utf-8", "replace")
        reader._after_cr = False
        if char == 0:
            continue
        if char in (8, 127):
            if line:
                line.pop()
                if echo:
                    writer.write(b"\b \b")
        elif len(line) < 4096:
            line.append(char)
            if echo:
                writer.write(bytes([char]))


def telnet_handler(gate):
    async def handle(core, session, reader, writer):
        await send(writer, bytes([IAC, WILL, 1, IAC, WILL, 3]))
        await send(writer, f"Ubuntu 22.04.3 LTS\r\n{core.settings.hostname} login: ")
        for attempt in range(6):
            username = (await telnet_line(core, reader, writer, True)).strip()
            await send(writer, "Password: ")
            password = await telnet_line(core, reader, writer, False)
            ok = gate.check(session.ip, username, password)
            session.auth(username, password, ok)
            if ok:
                break
            await asyncio.sleep(1)
            await send(writer, f"\r\nLogin incorrect\r\n{core.settings.hostname} login: ")
        else:
            return
        shell = Shell(core, session, username)
        await send(writer, "\r\n" + shell.prompt)
        for _ in range(1000):
            line = (await telnet_line(core, reader, writer, True)).strip()
            if line:
                session.command(line)
                await send(writer, (await shell.run(line)).replace("\n", "\r\n"))
            if shell.done:
                break
            await send(writer, shell.prompt)

    return handle


# ---- FTP (credential capture) ----
async def ftp_handler(core, session, reader, writer):
    await send(writer, "220 (vsFTPd 3.0.5)\r\n")
    username = ""
    for _ in range(40):
        raw = await asyncio.wait_for(reader.readline(), 60)
        if not raw:
            break
        verb, _, arg = raw.decode("utf-8", "replace").strip().partition(" ")
        verb = verb.upper()
        if verb == "USER":
            username = arg[:128]
            await send(writer, "331 Please specify the password.\r\n")
        elif verb == "PASS":
            session.auth(username, arg, False)
            await asyncio.sleep(1)
            await send(writer, "530 Login incorrect.\r\n")
        elif verb == "QUIT":
            await send(writer, "221 Goodbye.\r\n")
            break
        else:
            session.emit("ftp.command", f"{verb} {arg}"[:300], {"command": f"{verb} {arg}"[:1000]})
            await send(writer, "530 Please login with USER and PASS.\r\n")


# ---- Redis (unauthenticated instance, a favourite target for miners) ----
async def redis_read(reader):
    line = (await asyncio.wait_for(reader.readline(), 60)).rstrip(b"\r\n")
    if not line:
        return None
    if not line.startswith(b"*"):
        text = line.decode("utf-8", "replace")
        try:
            return shlex.split(text)
        except ValueError:
            return text.split()
    parts, total = [], 0
    for _ in range(min(int(line[1:]), 64)):
        header = (await reader.readline()).strip()
        if not header.startswith(b"$"):
            raise ValueError("protocol error")
        size = int(header[1:])
        total += size
        if size < 0 or total > 262144:
            raise ValueError("too large")
        parts.append((await reader.readexactly(size + 2))[:-2].decode("utf-8", "surrogateescape"))
    return parts


def bulk(text):
    data = text.encode("utf-8", "surrogateescape")
    return b"$%d\r\n%s\r\n" % (len(data), data)


async def redis_handler(core, session, reader, writer):
    store, size = {}, 0
    for _ in range(200):
        parts = await redis_read(reader)
        if not parts:
            break
        verb = parts[0].upper()
        shown = " ".join(parts)[:2000].encode("utf-8", "replace").decode()
        hits = []
        if verb == "AUTH":
            session.auth(parts[1] if len(parts) > 2 else "default", parts[-1], False)
        if verb in ("CONFIG", "SLAVEOF", "REPLICAOF", "MODULE", "EVAL", "FLUSHALL"):
            hits.append({"rule": "redis-abuse", "title": "Redis takeover attempt", "severity": 4, "technique": "T1190"})
        session.emit("redis.command", shown, {"command": shown}, hits)

        if verb == "PING":
            reply = b"+PONG\r\n"
        elif verb == "INFO":
            reply = bulk("# Server\r\nredis_version:6.0.16\r\nos:Linux 5.15.0-91-generic x86_64\r\narch_bits:64\r\n")
        elif verb == "SET" and len(parts) > 2:
            size += len(parts[2])
            if size < 262144:
                store[parts[1]] = parts[2]
                if len(parts[2]) >= 32:  # cron / ssh-key payloads are written this way
                    core.store_artifact(session, parts[2].encode("utf-8", "surrogateescape"), "redis", parts[1])
            reply = b"+OK\r\n"
        elif verb == "GET" and len(parts) > 1:
            reply = bulk(store[parts[1]]) if parts[1] in store else b"$-1\r\n"
        elif verb == "KEYS":
            reply = b"*%d\r\n" % len(store) + b"".join(bulk(k) for k in store)
        elif verb == "AUTH":
            reply = b"-ERR AUTH <password> called without any password configured for the default user.\r\n"
        elif verb == "QUIT":
            await send(writer, b"+OK\r\n")
            break
        else:
            reply = b"+OK\r\n"
        await send(writer, reply)
