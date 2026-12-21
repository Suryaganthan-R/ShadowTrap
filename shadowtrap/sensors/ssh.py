"""SSH honeypot: credential capture, interactive and exec shells, SFTP/SCP upload capture."""
import asyncio
import logging
import os
import shutil
import tempfile

import asyncssh

from ..shell import Shell

log = logging.getLogger("shadowtrap")


class LoginGate:
    """A shell login succeeds on the Nth password an address tries (shared by SSH and Telnet)."""

    def __init__(self, core):
        self.core = core
        self.tries, self.accepted = {}, {}

    def check(self, ip, username, password):
        if self.accepted.get(ip) == (username, password):
            return True
        if len(self.tries) > 20000:
            self.tries.clear()
            self.accepted.clear()
        self.tries[ip] = self.tries.get(ip, 0) + 1
        ok = bool(password) and self.tries[ip] >= self.core.settings.accept_after
        if ok:
            self.accepted[ip] = (username, password)
            self.tries[ip] = 0
        return ok


class HoneypotServer(asyncssh.SSHServer):
    def __init__(self, core, gate):
        self.core, self.gate = core, gate
        self.session = None
        self.conn = None
        self.admitted = False

    def connection_made(self, conn):
        self.conn = conn
        ip, port = conn.get_extra_info("peername")[:2]
        self.admitted = self.core.admit(ip)
        if not self.admitted:
            conn.abort()
            return
        self.ip = ip
        self.session = self.core.session("ssh", ip, port)
        conn.set_extra_info(st_session=self.session)
        # Hard cap on connection lifetime so idle or looping bots cannot pile up.
        self.timer = asyncio.get_running_loop().call_later(self.core.settings.session_timeout * 2, conn.close)

    def connection_lost(self, exc):
        if self.admitted:
            self.timer.cancel()
            self.core.release(self.ip)
            self.session.close()

    def begin_auth(self, username):
        client = self.conn.get_extra_info("client_version")
        self.session.emit("client", f"SSH client {client}", {"client": client})
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        ok = self.gate.check(self.ip, username, password)
        self.session.auth(username, password, ok)
        return ok

    def public_key_auth_supported(self):
        return True

    def validate_public_key(self, username, key):
        fingerprint = key.get_fingerprint()
        self.session.emit("ssh.publickey", f"Public key offered for {username}: {fingerprint}",
                          {"username": username[:128], "fingerprint": fingerprint})
        return False

    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        self.session.emit("ssh.forward", f"Tunnel requested to {dest_host}:{dest_port}",
                          {"host": str(dest_host)[:255], "port": dest_port},
                          [{"rule": "proxy-abuse", "title": "SSH used as a proxy", "severity": 3, "technique": "T1090"}])
        raise asyncssh.ChannelOpenError(asyncssh.OPEN_ADMINISTRATIVELY_PROHIBITED, "Administratively prohibited")

    def server_requested(self, listen_host, listen_port):
        return False


async def handle_process(core, process):
    session = process.get_extra_info("st_session")
    shell = Shell(core, session, process.get_extra_info("username"))
    try:
        if process.command is not None:  # ssh host "cmd", the usual bot behaviour
            session.command(process.command)
            process.stdout.write(await shell.run(process.command))
        else:
            process.stdout.write("Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n\n")
            process.stdout.write(shell.prompt)
            for _ in range(1000):
                try:
                    line = await asyncio.wait_for(process.stdin.readline(), core.settings.session_timeout)
                except (asyncssh.BreakReceived, asyncssh.SignalReceived, asyncssh.TerminalSizeChanged):
                    continue
                if not line:
                    break
                line = line.strip()
                if line:
                    session.command(line)
                    process.stdout.write(await shell.run(line))
                if shell.done:
                    break
                process.stdout.write(shell.prompt)
    except (asyncio.TimeoutError, asyncssh.Error, ConnectionError, BrokenPipeError):
        pass
    except Exception:
        log.exception("SSH session error")
    finally:
        process.exit(shell.status)


class CaptureSFTP(asyncssh.SFTPServer):
    """SFTP/SCP confined to a throwaway directory; uploads are harvested as artifacts."""

    def __init__(self, core, chan):
        self.core = core
        self.session = chan.get_connection().get_extra_info("st_session")
        self.root = tempfile.mkdtemp(dir=core.settings.data_dir / "tmp")
        self.written = 0
        self.files = 0
        super().__init__(chan, chroot=os.path.realpath(self.root).encode())

    def open(self, path, pflags, attrs):
        self.files += 1
        if self.files > 50:
            raise asyncssh.SFTPFailure("Quota exceeded")
        return super().open(path, pflags, attrs)

    def open56(self, path, desired_access, flags, attrs):
        self.files += 1
        if self.files > 50:
            raise asyncssh.SFTPFailure("Quota exceeded")
        return super().open56(path, desired_access, flags, attrs)

    def write(self, file_obj, offset, data):
        self.written += len(data)
        if offset + len(data) > self.core.settings.max_upload_bytes or self.written > self.core.settings.max_upload_bytes * 2:
            raise asyncssh.SFTPFailure("No space left on device")
        return super().write(file_obj, offset, data)

    # Calls that could resize files, make links or reveal the host are refused or ignored.
    def setstat(self, path, attrs):
        pass

    def lsetstat(self, path, attrs):
        pass

    def fsetstat(self, file_obj, attrs):
        pass

    def symlink(self, oldpath, newpath):
        raise asyncssh.SFTPPermissionDenied("Permission denied")

    def link(self, oldpath, newpath):
        raise asyncssh.SFTPPermissionDenied("Permission denied")

    def statvfs(self, path):
        raise asyncssh.SFTPOpUnsupported("Unsupported")

    def fstatvfs(self, file_obj):
        raise asyncssh.SFTPOpUnsupported("Unsupported")

    def exit(self):
        try:
            for folder, _, names in os.walk(self.root):
                for name in names[:50]:
                    path = os.path.join(folder, name)
                    if os.path.isfile(path) and not os.path.islink(path):
                        with open(path, "rb") as handle:
                            content = handle.read(self.core.settings.max_upload_bytes)
                        self.core.store_artifact(self.session, content, "sftp/scp", name)
        finally:
            shutil.rmtree(self.root, ignore_errors=True)


def load_host_key(data_dir):
    """Every deployment generates and keeps its own host key."""
    path = data_dir / "keys" / "ssh_host_rsa"
    if not path.exists():
        key = asyncssh.generate_private_key("ssh-rsa", key_size=3072)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(key.export_private_key())
    return str(path)


async def start(core, gate, host, port):
    return await asyncssh.listen(
        host, port,
        server_factory=lambda: HoneypotServer(core, gate),
        server_host_keys=[load_host_key(core.settings.data_dir)],
        server_version=core.settings.ssh_banner,
        process_factory=lambda process: handle_process(core, process),
        sftp_factory=lambda chan: CaptureSFTP(core, chan),
        allow_scp=True,
        errors="replace",
        login_timeout=60,
    )
