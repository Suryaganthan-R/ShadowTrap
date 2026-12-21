"""Emulated Linux shell over an in-memory filesystem. Nothing here touches the host."""
import base64
import codecs
import hashlib
import posixpath
import re
import shlex
import time

from .fetch import fetch

MAX_FILE = 1024 * 1024
MAX_FS = 4 * 1024 * 1024
MAX_OUTPUT = 64 * 1024

KERNEL = "5.15.0-91-generic"
UNAME_ALL = "Linux {host} " + KERNEL + " #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux"

BINARIES = ("bash sh ls cat cp mv rm mkdir touch chmod chown echo pwd id whoami uname ps netstat ss grep head tail wc "
            "wget curl tar nproc lscpu free df uptime hostname w crontab history which env").split()


class VFS:
    """path -> bytes for files, None for directories."""

    def __init__(self, hostname, canaries):
        self.nodes = {"/": None}
        self.used = 0
        for d in ("bin boot dev etc home lib media mnt opt proc root run sbin srv sys tmp usr var usr/bin usr/sbin "
                  "usr/local var/log var/www var/www/html var/backups var/tmp var/spool dev/shm root/.ssh root/.aws "
                  "home/deploy opt/app").split():
            self.nodes["/" + d] = None
        cpu = ("processor\t: {n}\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) CPU @ 2.20GHz\n"
               "cpu MHz\t\t: 2200.000\ncache size\t: 39424 KB\n\n")
        files = {
            "/etc/hostname": hostname + "\n",
            "/etc/issue": "Ubuntu 22.04.3 LTS \\n \\l\n\n",
            "/etc/os-release": 'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nID=ubuntu\n',
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                           "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nsshd:x:109:65534::/run/sshd:/usr/sbin/nologin\n"
                           "deploy:x:1000:1000:deploy:/home/deploy:/bin/bash\n",
            "/etc/shadow": "root:$6$%s:19700:0:99999:7:::\ndeploy:$6$%s:19700:0:99999:7:::\n" % (
                _fake_hash(canaries["admin_password"]), _fake_hash(canaries["db_password"])),
            "/proc/cpuinfo": cpu.format(n=0) + cpu.format(n=1),
            "/proc/meminfo": "MemTotal:        4018656 kB\nMemFree:          412300 kB\nMemAvailable:    2891004 kB\n",
            "/proc/version": f"Linux version {KERNEL} (buildd@lcy02-amd64-001) #101-Ubuntu SMP\n",
            "/root/.bash_history": "apt update\nsystemctl restart nginx\ncat /opt/app/.env\n",
            "/root/.aws/credentials": "[default]\naws_access_key_id = %s\naws_secret_access_key = %s\n" % (
                canaries["aws_key_id"], canaries["aws_secret"]),
            "/opt/app/.env": "DB_HOST=127.0.0.1\nDB_USER=app\nDB_PASSWORD=%s\nADMIN_PASSWORD=%s\n" % (
                canaries["db_password"], canaries["admin_password"]),
            "/var/www/html/index.html": "<html><body><h1>Welcome to nginx!</h1></body></html>\n",
        }
        for path, text in files.items():
            self.nodes[path] = text.encode()
        for name in BINARIES:
            self.nodes["/bin/" + name] = b"\x7fELF\x02\x01\x01\x00"

    def is_dir(self, path):
        return path in self.nodes and self.nodes[path] is None

    def is_file(self, path):
        return self.nodes.get(path) is not None

    def children(self, path):
        prefix = path.rstrip("/") + "/"
        return sorted(p[len(prefix):] for p in self.nodes if p.startswith(prefix) and p != "/" and "/" not in p[len(prefix):])

    def write(self, path, content, append=False):
        if not self.is_dir(posixpath.dirname(path)) or self.is_dir(path):
            return False
        old = self.nodes.get(path) or b""
        new = (old + content if append else content)[:MAX_FILE]
        if self.used + len(new) - len(old) > MAX_FS or (path not in self.nodes and len(self.nodes) > 2000):
            return False
        self.used += len(new) - len(old)
        self.nodes[path] = new
        return True

    def mkdir(self, path):
        if path in self.nodes or not self.is_dir(posixpath.dirname(path)) or len(self.nodes) > 2000:
            return False
        self.nodes[path] = None
        return True

    def remove(self, path):
        if path == "/":
            return
        for p in [p for p in self.nodes if p == path or p.startswith(path + "/")]:
            self.used -= len(self.nodes.pop(p) or b"")


def _fake_hash(seed):
    digest = base64.b64encode(hashlib.sha512(seed.encode()).digest()).decode().replace("+", ".").rstrip("=")
    return digest[:8] + "$" + digest[8:94]


class Shell:
    def __init__(self, core, session, username="root"):
        self.core, self.session = core, session
        self.user = re.sub(r"[^\w.-]", "", username or "")[:32] or "root"
        self.host = core.settings.hostname
        self.vfs = VFS(self.host, core.db.secret("canaries", _canaries))
        self.home = "/root" if self.user == "root" else f"/home/{self.user}"
        parent = posixpath.dirname(self.home)
        self.vfs.mkdir(parent)
        self.vfs.mkdir(self.home)
        self.cwd = self.home
        self.history = []
        self.done = False
        self.status = 0
        self.dirty = set()
        self.started = time.time()

    @property
    def prompt(self):
        cwd = "~" + self.cwd[len(self.home):] if self.cwd == self.home or self.cwd.startswith(self.home + "/") else self.cwd
        return f"{self.user}@{self.host}:{cwd}{'#' if self.user == 'root' else '$'} "

    def path(self, p):
        if p == "~" or p.startswith("~/"):
            p = self.home + p[1:]
        return posixpath.normpath(posixpath.join(self.cwd, p)).replace("//", "/")

    async def run(self, line, depth=0):
        """Execute one command line and return its output."""
        if depth == 0:
            self.history.append(line)
            del self.history[:-200]
        out, total = [], 0
        for operator, words, redirect in parse(line[:8192])[:40]:
            if self.done or total > MAX_OUTPUT:
                break
            if (operator == "&&" and self.status) or (operator == "||" and not self.status):
                continue
            stdin = out.pop() if operator == "|" and out else ""
            self.status = 0
            text = await self.execute(words, stdin, depth) if words else ""
            if redirect:
                mode, target = redirect
                if target != "/dev/null":
                    path = self.path(target)
                    if self.vfs.write(path, text.encode("utf-8", "surrogateescape"), mode == ">>"):
                        self.dirty.add(path)
                text = ""
            out.append(text)
            total += len(text)
        if depth == 0:
            self.capture_written_files()
        return "".join(out)[:MAX_OUTPUT]

    def capture_written_files(self):
        """Anything the attacker wrote (echo/printf droppers, keys, scripts) is kept as evidence."""
        for path in list(self.dirty):
            content = self.vfs.nodes.get(path)
            if content and len(content) >= 16:
                self.core.store_artifact(self.session, content, "shell-write", path)
        self.dirty.clear()

    def fail(self, message, status=1):
        self.status = status
        return message + "\n"

    async def execute(self, words, stdin, depth):
        # leading VAR=value assignments
        while words and re.match(r"^\w+=", words[0]):
            words = words[1:]
        if not words:
            return ""
        name, args = words[0], words[1:]
        base = name.rsplit("/", 1)[-1]

        if base in ("sudo", "nohup", "time", "exec", "setsid"):
            args = [a for i, a in enumerate(args) if not (a.startswith("-") and all(x.startswith("-") for x in args[:i]))]
            return await self.execute(args, stdin, depth) if args else ""
        if base == "busybox":
            if not args:
                return "BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\n"
            if args[0] in BINARIES:
                return await self.execute(args, stdin, depth)
            return self.fail(f"{args[0]}: applet not found", 127)
        if base in ("sh", "bash", "ash") and depth < 3:
            if "-c" in args[:-1]:
                return await self.run(args[args.index("-c") + 1], depth + 1)
            script = stdin
            files = [a for a in args if not a.startswith("-")]
            if files:
                content = self.vfs.nodes.get(self.path(files[0]))
                if content is None:
                    return self.fail(f"{base}: {files[0]}: No such file or directory", 127)
                script = content.decode("utf-8", "replace")
            out = [await self.run(l, depth + 1) for l in script.splitlines()[:30] if l.strip() and not l.startswith("#")]
            return "".join(out)
        if name.startswith(("./", "/tmp/", "/var/tmp/", "/dev/shm/")):
            if not self.vfs.is_file(self.path(name)):
                return self.fail(f"bash: {name}: No such file or directory", 127)
            return ""  # a launched dropper appears to run silently

        handler = getattr(self, "cmd_" + base.replace("-", "_").replace("[", "test"), None)
        if handler is None:
            return self.fail(f"bash: {name}: command not found", 127)
        result = handler(args, stdin)
        return await result if hasattr(result, "__await__") else result

    # ---- commands ----
    def cmd_exit(self, args, stdin):
        self.done = True
        return ""

    cmd_logout = cmd_quit = cmd_exit

    def cmd_pwd(self, args, stdin):
        return self.cwd + "\n"

    def cmd_cd(self, args, stdin):
        target = self.path(args[0] if args else self.home)
        if not self.vfs.is_dir(target):
            return self.fail(f"bash: cd: {args[0]}: No such file or directory")
        self.cwd = target
        return ""

    def cmd_ls(self, args, stdin):
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        out = []
        for arg in [a for a in args if not a.startswith("-")] or ["."]:
            path = self.path(arg)
            if self.vfs.is_file(path):
                names, base = [posixpath.basename(path)], posixpath.dirname(path)
            elif self.vfs.is_dir(path):
                names, base = self.vfs.children(path), path
                if "a" in flags:
                    names = [".", ".."] + names
                else:
                    names = [n for n in names if not n.startswith(".")]
            else:
                out.append(self.fail(f"ls: cannot access '{arg}': No such file or directory", 2))
                continue
            if "l" in flags:
                lines = [f"total {len(names) * 4}"]
                for n in names:
                    content = self.vfs.nodes.get(posixpath.normpath(posixpath.join(base, n)))
                    mode, size = ("drwxr-xr-x", 4096) if content is None else ("-rw-r--r--", len(content))
                    lines.append(f"{mode} 1 root root {size:>7} Jan 12 09:14 {n}")
                out.append("\n".join(lines) + "\n")
            elif names:
                out.append("  ".join(names) + "\n")
        return "".join(out)

    def _read(self, args, stdin, command):
        files = [a for a in args if not a.startswith("-")]
        if not files:
            return stdin
        out = []
        for name in files:
            content = self.vfs.nodes.get(self.path(name))
            if content is None:
                out.append(self.fail(f"{command}: {name}: No such file or directory"))
            else:
                out.append(content.decode("utf-8", "replace"))
        return "".join(out)

    def cmd_cat(self, args, stdin):
        return self._read(args, stdin, "cat")

    def cmd_head(self, args, stdin):
        count, rest = _line_count(args)
        return "".join(self._read(rest, stdin, "head").splitlines(True)[:count])

    def cmd_tail(self, args, stdin):
        count, rest = _line_count(args)
        return "".join(self._read(rest, stdin, "tail").splitlines(True)[-count:]) if count else ""

    def cmd_grep(self, args, stdin):
        plain = [a for a in args if not a.startswith("-")]
        if not plain:
            return self.fail("Usage: grep [OPTION]... PATTERNS [FILE]...", 2)
        needle = plain[0]
        lines = [l for l in self._read(plain[1:], stdin, "grep").splitlines(True)
                 if (needle.lower() in l.lower() if "-i" in args else needle in l) != ("-v" in args)]
        if not lines:
            self.status = 1
        return f"{len(lines)}\n" if "-c" in args else "".join(lines)

    def cmd_wc(self, args, stdin):
        text = self._read(args, stdin, "wc")
        if "-l" in args:
            return f"{text.count(chr(10))}\n"
        return f"{text.count(chr(10)):>7}{len(text.split()):>8}{len(text):>8}\n"

    def cmd_echo(self, args, stdin):
        newline, escapes = True, False
        while args and re.fullmatch(r"-[neE]+", args[0]):
            newline &= "n" not in args[0]
            escapes |= "e" in args[0]
            args = args[1:]
        text = " ".join(args).replace("$?", str(self.status)).replace("$SHELL", "/bin/bash").replace("$HOME", self.home)
        if escapes:
            text = _unescape(text)
        return text + ("\n" if newline else "")

    def cmd_printf(self, args, stdin):
        return _unescape(args[0].replace("%s", " ".join(args[1:]))) if args else ""

    def cmd_base64(self, args, stdin):
        data = self._read(args, stdin, "base64").encode("utf-8", "surrogateescape")
        if "-d" in args or "--decode" in args:
            try:
                return base64.b64decode(data, validate=False).decode("utf-8", "surrogateescape")
            except ValueError:
                return self.fail("base64: invalid input")
        return base64.b64encode(data).decode() + "\n"

    def cmd_whoami(self, args, stdin):
        return self.user + "\n"

    def cmd_id(self, args, stdin):
        uid = 0 if self.user == "root" else 1000
        return f"uid={uid}({self.user}) gid={uid}({self.user}) groups={uid}({self.user})\n"

    def cmd_hostname(self, args, stdin):
        return self.host + "\n"

    def cmd_uname(self, args, stdin):
        flags = "".join(a[1:] for a in args if a.startswith("-"))
        if "a" in flags:
            return UNAME_ALL.format(host=self.host) + "\n"
        values = [("s", "Linux"), ("n", self.host), ("r", KERNEL), ("m", "x86_64")]
        return " ".join(v for k, v in values if k in flags) + "\n" if flags else "Linux\n"

    def cmd_nproc(self, args, stdin):
        return "2\n"

    def cmd_lscpu(self, args, stdin):
        return ("Architecture:            x86_64\nCPU(s):                  2\n"
                "Model name:              Intel(R) Xeon(R) CPU @ 2.20GHz\n")

    def cmd_free(self, args, stdin):
        return ("               total        used        free      shared  buff/cache   available\n"
                "Mem:         4018656      902312      412300        4120     2704044     2891004\n"
                "Swap:              0           0           0\n")

    def cmd_df(self, args, stdin):
        return ("Filesystem      Size  Used Avail Use% Mounted on\n"
                "/dev/vda1        39G  6.1G   33G  16% /\n")

    def cmd_uptime(self, args, stdin):
        return time.strftime(" %H:%M:%S") + " up 37 days,  4:12,  1 user,  load average: 0.08, 0.05, 0.01\n"

    def cmd_w(self, args, stdin):
        return (self.cmd_uptime([], "") + "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
                f"{self.user:<9}pts/0    {self.session.ip:<17}{time.strftime('%H:%M', time.localtime(self.started))}"
                "    0.00s  0.02s  0.00s w\n")

    cmd_who = cmd_w

    def cmd_ps(self, args, stdin):
        now = time.strftime("%H:%M")
        return ("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                "root           1  0.0  0.3 167744 13112 ?        Ss   Jan12   0:41 /sbin/init\n"
                "root         612  0.0  0.2  15432  9100 ?        Ss   Jan12   0:02 sshd: /usr/sbin/sshd -D\n"
                "www-data     833  0.0  0.1  55864  6620 ?        S    Jan12   0:19 nginx: worker process\n"
                f"{self.user:<9}{2231:>7}  0.0  0.1   8732  5312 pts/0    Ss   {now}   0:00 -bash\n"
                f"{self.user:<9}{2250:>7}  0.0  0.0  10068  3384 pts/0    R+   {now}   0:00 ps aux\n")

    def cmd_netstat(self, args, stdin):
        return ("Active Internet connections (servers and established)\n"
                "Proto Recv-Q Send-Q Local Address           Foreign Address         State\n"
                "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN\n"
                "tcp        0      0 127.0.0.1:5432          0.0.0.0:*               LISTEN\n"
                f"tcp        0      0 10.0.0.4:22             {self.session.ip + ':50122':<24}ESTABLISHED\n")

    cmd_ss = cmd_netstat

    def cmd_history(self, args, stdin):
        if "-c" in args:
            self.history.clear()
            return ""
        return "".join(f"{i:>5}  {c}\n" for i, c in enumerate(self.history, 1))

    def cmd_env(self, args, stdin):
        return f"SHELL=/bin/bash\nUSER={self.user}\nHOME={self.home}\nPWD={self.cwd}\nPATH=/usr/local/bin:/usr/bin:/bin\n"

    def cmd_which(self, args, stdin):
        out = "".join(f"/bin/{a}\n" for a in args if a in BINARIES)
        self.status = 0 if out else 1
        return out

    def cmd_mkdir(self, args, stdin):
        out = ""
        for a in [a for a in args if not a.startswith("-")]:
            path = self.path(a)
            if "-p" in args:
                parts = path.strip("/").split("/")
                for i in range(len(parts)):
                    self.vfs.mkdir("/" + "/".join(parts[: i + 1]))
            elif not self.vfs.mkdir(path):
                out += self.fail(f"mkdir: cannot create directory '{a}': File exists or missing parent")
        return out

    def cmd_touch(self, args, stdin):
        for a in [a for a in args if not a.startswith("-")]:
            self.vfs.write(self.path(a), b"", append=True)
        return ""

    def cmd_rm(self, args, stdin):
        flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
        out = ""
        for a in [a for a in args if not a.startswith("-")]:
            path = self.path(a.rstrip("*") or ".")
            if self.vfs.is_dir(path) and "r" not in flags:
                out += self.fail(f"rm: cannot remove '{a}': Is a directory")
            elif path in self.vfs.nodes:
                self.vfs.remove(path)
            elif "f" not in flags:
                out += self.fail(f"rm: cannot remove '{a}': No such file or directory")
        return out

    def _copy(self, args, command, move):
        plain = [a for a in args if not a.startswith("-")]
        if len(plain) != 2:
            return self.fail(f"{command}: missing destination file operand")
        src, dst = self.path(plain[0]), self.path(plain[1])
        if not self.vfs.is_file(src):
            return self.fail(f"{command}: cannot stat '{plain[0]}': No such file or directory")
        if self.vfs.is_dir(dst):
            dst = posixpath.join(dst, posixpath.basename(src))
        if src == dst:
            return self.fail(f"{command}: '{plain[0]}' and '{plain[1]}' are the same file")
        if not self.vfs.write(dst, self.vfs.nodes[src]):
            return self.fail(f"{command}: cannot create '{plain[1]}': No such file or directory")
        if move:
            self.vfs.remove(src)
        return ""

    def cmd_cp(self, args, stdin):
        return self._copy(args, "cp", False)

    def cmd_mv(self, args, stdin):
        return self._copy(args, "mv", True)

    def cmd_chmod(self, args, stdin):
        return ""

    cmd_chown = cmd_chattr = cmd_export = cmd_unset = cmd_set = cmd_ulimit = cmd_sleep = cmd_kill = cmd_pkill = \
        cmd_killall = cmd_sync = cmd_true = cmd_chmod

    def cmd_false(self, args, stdin):
        self.status = 1
        return ""

    def cmd_crontab(self, args, stdin):
        if "-l" in args:
            return self.fail(f"no crontab for {self.user}")
        return ""

    def cmd_tar(self, args, stdin):
        return self.fail("tar: This does not look like a tar archive\ntar: Exiting with failure status due to previous errors", 2)

    def cmd_passwd(self, args, stdin):
        return self.fail("passwd: Authentication token manipulation error")

    async def cmd_wget(self, args, stdin):
        return await self._download("wget", args)

    async def cmd_curl(self, args, stdin):
        return await self._download("curl", args)

    async def _download(self, tool, args):
        out_name, urls, skip = None, [], False
        output_flag = "-O" if tool == "wget" else "-o"
        for i, a in enumerate(args):
            if skip:
                skip = False
            elif a == output_flag and i + 1 < len(args):
                out_name, skip = args[i + 1], True
            elif not a.startswith("-"):
                urls.append(a)
        if not urls:
            return self.fail(f"{tool}: missing URL")
        url = urls[0] if "://" in urls[0] else "http://" + urls[0]
        host = url.split("/")[2]
        content = None
        if self.core.settings.fetch_payloads:
            content = await fetch(url, self.core.settings.max_upload_bytes)
        if content is None:
            # Nothing was retrieved, so report a network failure rather than invent a file.
            if tool == "curl":
                return self.fail(f"curl: (28) Failed to connect to {host} port 80: Connection timed out", 28)
            return self.fail(f"--{time.strftime('%Y-%m-%d %H:%M:%S')}--  {url}\nConnecting to {host}... "
                             "failed: Connection timed out.\nGiving up.", 4)
        name = out_name or posixpath.basename(url.split("?")[0].split("://", 1)[1]) or "index.html"
        if "/" not in url.split("://", 1)[1].rstrip("/") and not out_name:
            name = "index.html"
        self.core.store_artifact(self.session, content, "download", name, url)
        to_stdout = (tool == "curl" and not out_name and "-O" not in args) or out_name == "-"
        if to_stdout:
            return content.decode("utf-8", "replace")
        self.vfs.write(self.path(name), content)
        if tool == "curl":
            return ""
        return (f"--{time.strftime('%Y-%m-%d %H:%M:%S')}--  {url}\nHTTP request sent, awaiting response... 200 OK\n"
                f"Length: {len(content)}\nSaving to: '{name}'\n\n'{name}' saved [{len(content)}/{len(content)}]\n\n")


def _canaries():
    from .core import new_canaries
    return new_canaries()


def _line_count(args):
    count, rest, skip = 10, [], False
    for i, a in enumerate(args):
        if skip:
            skip = False
        elif a == "-n" and i + 1 < len(args):
            count, skip = int(args[i + 1]) if args[i + 1].isdigit() else 10, True
        elif re.fullmatch(r"-n?\d+", a):
            count = int(a.lstrip("-n"))
        else:
            rest.append(a)
    return count, rest


def _unescape(text):
    """Interpret \\xNN, \\n and friends, keeping the result byte-exact."""
    try:
        raw = codecs.escape_decode(text.encode("utf-8", "surrogateescape"))[0]
    except ValueError:  # malformed \x sequence or trailing backslash
        return text
    return raw.decode("utf-8", "surrogateescape")


def parse(line):
    """Split a line into (operator, words, redirect) steps, respecting quotes."""
    lexer = shlex.shlex(line, posix=True, punctuation_chars=";&|<>")
    lexer.whitespace_split = True
    try:
        tokens = list(lexer)
    except ValueError:
        tokens = line.split()
    steps, words, redirect, operator, pending = [], [], None, ";", None
    for token in tokens:
        if token and set(token) <= set(";&|<>"):
            if ">" in token:
                if words and words[-1] in ("1", "2"):
                    words.pop()
                pending = ">>" if ">>" in token else ">"
                continue
            if "<" in token:
                continue
            steps.append((operator, words, redirect))
            words, redirect, pending = [], None, None
            operator = token if token in ("&&", "||", "|") else ";"
        elif pending:
            if not token.isdigit():
                redirect = (pending, token)
            pending = None
        else:
            words.append(token)
    steps.append((operator, words, redirect))
    return steps
