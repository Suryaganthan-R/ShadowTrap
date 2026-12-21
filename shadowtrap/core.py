"""Event pipeline: sensors emit, one consumer scores, stores, alerts and broadcasts."""
import asyncio
import hashlib
import json
import logging
import time
import uuid
from collections import Counter

from . import detection
from .db import Database
from .integrations import Notifier, geolocate

log = logging.getLogger("shadowtrap")

BRUTE_ATTEMPTS, BRUTE_WINDOW = 8, 120
ALERT_MERGE_WINDOW = 600


def clip(value, limit):
    return None if value is None else str(value)[:limit]


class Session:
    """One attacker connection. Sensors report everything through this."""

    def __init__(self, core, protocol, ip, port, client=""):
        self.core, self.protocol, self.ip = core, protocol, ip
        self.id = uuid.uuid4().hex
        self.ignored = ip in core.settings.ignore_ips
        self.username = None
        self.commands = []
        self.closed = False
        self.emit("session.open", f"{protocol.upper()} connection from {ip}", {"src_port": port, "client": client})

    def emit(self, type_, summary, data=None, hits=None):
        if not self.ignored:
            self.core.emit({"ts": time.time(), "session_id": self.id, "protocol": self.protocol, "src_ip": self.ip,
                            "type": type_, "summary": clip(summary, 500), "data": data or {}, "hits": hits or []})

    def auth(self, username, password, success, method="password"):
        self.username = username
        self.emit("auth", f"Login {'accepted' if success else 'rejected'}: {username}",
                  {"username": clip(username, 128), "password": clip(password, 256), "success": success, "method": method})

    def command(self, command):
        command = command[:8192]
        if len(self.commands) < 500:
            self.commands.append(command)
        self.emit("command", command, {"command": command}, detection.analyze_command(command))

    def close(self):
        if self.closed:
            return
        self.closed = True
        fingerprint = hashlib.sha256("\n".join(self.commands).encode()).hexdigest()[:16] if self.commands else None
        self.emit("session.close", "Connection closed", {"fingerprint": fingerprint})


class Core:
    def __init__(self, settings):
        self.settings = settings
        for sub in ("", "artifacts", "keys", "tmp"):
            (settings.data_dir / sub).mkdir(parents=True, exist_ok=True)
        self.db = Database(settings.data_dir / "shadowtrap.db")
        self.notifier = Notifier(settings)
        self.queue = asyncio.Queue(maxsize=20000)
        self.dropped = 0
        self.subscribers = set()
        self.active = Counter()          # open connections per IP
        self.attempts = {}               # ip -> recent login attempt times
        self.sensors = {}                # name -> {"port", "status"}
        self.started = time.time()
        self._geo_pending = set()
        self._geo_limit = asyncio.Semaphore(2)
        self._tasks = set()

    # ---- connection accounting ----
    def admit(self, ip):
        if sum(self.active.values()) >= self.settings.max_connections or self.active[ip] >= self.settings.max_connections_per_ip:
            return False
        self.active[ip] += 1
        return True

    def release(self, ip):
        self.active[ip] -= 1
        if self.active[ip] <= 0:
            del self.active[ip]

    def session(self, protocol, ip, port, client=""):
        return Session(self, protocol, ip, port, client)

    # ---- artifacts ----
    def store_artifact(self, session, content, source, name="", url=""):
        if not content or session.ignored:
            return None
        content = content[: self.settings.max_upload_bytes]
        sha = hashlib.sha256(content).hexdigest()
        path = self.settings.data_dir / "artifacts" / sha
        if not path.exists():
            used = self.db.scalar("SELECT COALESCE(SUM(size),0) FROM artifacts")
            if used + len(content) > self.settings.max_artifact_store:
                log.warning("artifact store is full; %s was not saved", sha)
                return None
            path.write_bytes(content)
            path.chmod(0o600)
        hit = {"rule": "artifact", "title": "File captured from attacker", "severity": 3, "technique": "T1105"}
        session.emit("file", f"Captured {name or 'file'} ({len(content)} bytes)",
                     {"sha256": sha, "size": len(content), "source": source, "name": clip(name, 255), "url": clip(url, 2000)}, [hit])
        return sha

    # ---- pipeline ----
    def emit(self, event):
        try:
            self.queue.put_nowait(event)
        except asyncio.QueueFull:
            self.dropped += 1

    def spawn(self, coro):
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def run(self):
        while True:
            event = await self.queue.get()
            try:
                self.process(event)
            except Exception:
                log.exception("failed to process event")
            finally:
                self.queue.task_done()

    async def maintenance(self):
        while True:
            self.purge()
            cutoff = time.time() - BRUTE_WINDOW
            self.attempts = {ip: t for ip, t in self.attempts.items() if t[-1] > cutoff}
            await asyncio.sleep(3600)

    def purge(self):
        """Apply retention and size limits so a flood cannot fill the disk forever."""
        db, days = self.db, self.settings.retention_days
        db.purge_older_than(days)
        if days > 0:
            cutoff = time.time() - days * 86400
            for row in db.rows("SELECT sha256 FROM artifacts WHERE last_seen<?", (cutoff,)):
                (self.settings.data_dir / "artifacts" / row["sha256"]).unlink(missing_ok=True)
            db.execute("DELETE FROM artifacts WHERE last_seen<?", (cutoff,))
        newest = db.scalar("SELECT MAX(id) FROM events") or 0
        db.execute("DELETE FROM events WHERE id<=?", (newest - self.settings.max_events,))

    def process(self, ev):
        db, ip, ts, data, kind = self.db, ev["src_ip"], ev["ts"], ev["data"], ev["type"]
        hits = list(ev.pop("hits", []))

        if kind == "session.open":
            db.execute("INSERT INTO sessions(id,protocol,src_ip,src_port,started,client) VALUES(?,?,?,?,?,?)",
                       (ev["session_id"], ev["protocol"], ip, data.get("src_port"), ts, clip(data.get("client"), 255)))
        elif kind == "client":
            db.execute("UPDATE sessions SET client=? WHERE id=?", (clip(data.get("client"), 255), ev["session_id"]))
        elif kind == "auth":
            db.execute("INSERT INTO credentials(ts,src_ip,protocol,username,password,success) VALUES(?,?,?,?,?,?)",
                       (ts, ip, ev["protocol"], data["username"], data["password"], int(data["success"])))
            db.execute("UPDATE sessions SET username=?, password=? WHERE id=?",
                       (data["username"], data["password"], ev["session_id"]))
            times = [t for t in self.attempts.get(ip, []) if t > ts - BRUTE_WINDOW] + [ts]
            self.attempts[ip] = times[-100:]
            if len(times) >= BRUTE_ATTEMPTS:
                hits.append({"rule": "brute-force", "title": "Brute-force login attack", "severity": 3, "technique": "T1110"})
            if data["success"]:
                hits.append({"rule": "intrusion", "title": "Attacker logged in to decoy", "severity": 2, "technique": "T1078"})
            if data["password"] and data["password"] in self.canaries():
                hits.append({"rule": "canary", "title": "Planted canary credential reused", "severity": 4, "technique": "T1078"})
        elif kind == "command":
            db.execute("UPDATE sessions SET commands=commands+1 WHERE id=?", (ev["session_id"],))
        elif kind == "session.close":
            db.execute("UPDATE sessions SET ended=?, fingerprint=? WHERE id=?", (ts, data.get("fingerprint"), ev["session_id"]))
        elif kind == "file":
            db.execute("""INSERT INTO artifacts(sha256,first_seen,last_seen,size,source,name,src_ip,session_id,url)
                          VALUES(?,?,?,?,?,?,?,?,?)
                          ON CONFLICT(sha256) DO UPDATE SET hits=hits+1, last_seen=excluded.last_seen""",
                       (data["sha256"], ts, ts, data["size"], data["source"], data["name"], ip, ev["session_id"], data["url"]))

        # A canary secret typed or sent anywhere means someone read and used the bait.
        if kind in ("command", "http.request", "redis.command"):
            text = json.dumps(data)
            if any(c in text for c in self.canaries()):
                hits.append({"rule": "canary", "title": "Planted canary credential reused", "severity": 4, "technique": "T1078"})

        severity = max((h["severity"] for h in hits), default=0)
        techniques = ",".join(sorted({h["technique"] for h in hits}))
        cur = db.execute(
            "INSERT INTO events(ts,session_id,protocol,src_ip,type,summary,data,severity,techniques) VALUES(?,?,?,?,?,?,?,?,?)",
            (ts, ev["session_id"], ev["protocol"], ip, kind, ev["summary"], json.dumps(data), severity, techniques))
        if severity:
            db.execute("UPDATE sessions SET severity=MAX(severity,?) WHERE id=?", (severity, ev["session_id"]))

        if kind != "session.close":
            text = "\n".join(str(data.get(k, "")) for k in ("command", "target", "body", "url"))
            for ioc_kind, value in detection.extract_iocs(text):
                if value != ip:
                    db.execute("""INSERT INTO iocs(value,kind,first_seen,last_seen,src_ip) VALUES(?,?,?,?,?)
                                  ON CONFLICT(value,kind) DO UPDATE SET hits=hits+1, last_seen=excluded.last_seen""",
                               (value[:2000], ioc_kind, ts, ts, ip))

        points = sum({0: 0, 1: 1, 2: 3, 3: 8, 4: 20}[h["severity"]] for h in hits)
        db.execute("""INSERT INTO attackers(ip,first_seen,last_seen,score,events) VALUES(?,?,?,?,1)
                      ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen, events=events+1,
                      score=MIN(100, score+excluded.score)""", (ip, ts, ts, min(points, 100)))

        for hit in hits:
            if hit["severity"] >= 2:
                self.raise_alert(hit, ev)

        self.broadcast({"kind": "event", "event": {**ev, "id": cur.lastrowid, "severity": severity, "techniques": techniques}})
        if kind == "session.open":
            self.locate(ip)

    def canaries(self):
        return self.db.secret("canaries", new_canaries).values()

    def raise_alert(self, hit, ev):
        db, ts, ip = self.db, ev["ts"], ev["src_ip"]
        existing = db.one("SELECT id FROM alerts WHERE rule=? AND src_ip=? AND status!='closed' AND updated>?",
                          (hit["rule"], ip, ts - ALERT_MERGE_WINDOW))
        if existing:
            db.execute("UPDATE alerts SET hits=hits+1, updated=?, session_id=? WHERE id=?",
                       (ts, ev["session_id"], existing["id"]))
            return
        alert = {"ts": ts, "rule": hit["rule"], "title": hit["title"], "severity": hit["severity"], "src_ip": ip,
                 "session_id": ev["session_id"], "evidence": ev["summary"], "techniques": hit["technique"]}
        cur = db.execute("""INSERT INTO alerts(ts,updated,rule,title,severity,src_ip,session_id,evidence,techniques)
                            VALUES(?,?,?,?,?,?,?,?,?)""",
                         (ts, ts, alert["rule"], alert["title"], alert["severity"], ip, ev["session_id"],
                          alert["evidence"], alert["techniques"]))
        alert["id"] = cur.lastrowid
        self.broadcast({"kind": "alert", "alert": alert})
        threshold = detection.SEVERITY_LEVEL.get(self.settings.notify_min_severity, 3)
        if hit["severity"] >= threshold and any(self.notifier.channels.values()):
            self.spawn(self.notifier.send(alert))

    def locate(self, ip):
        row = self.db.one("SELECT country FROM attackers WHERE ip=?", (ip,))
        if (row and row["country"]) or ip in self._geo_pending or len(self._geo_pending) > 500:
            return
        self._geo_pending.add(ip)

        async def lookup():
            try:
                async with self._geo_limit:
                    geo = await geolocate(ip, self.settings.geoip_provider)
                    if geo:
                        self.db.execute("""UPDATE attackers SET country=:country, country_code=:country_code, city=:city,
                                           lat=:lat, lon=:lon, org=:org, asn=:asn WHERE ip=:ip""", {**geo, "ip": ip})
                        self.broadcast({"kind": "geo", "ip": ip, **geo})
                        await asyncio.sleep(1.5)  # free tier allows 45 lookups a minute
            finally:
                self._geo_pending.discard(ip)

        self.spawn(lookup())

    def broadcast(self, message):
        for queue in list(self.subscribers):
            if not queue.full():
                queue.put_nowait(message)


def new_canaries():
    import secrets
    import string

    upper = string.ascii_uppercase + string.digits
    return {
        "db_password": "Pg-" + secrets.token_urlsafe(12),
        "aws_key_id": "AKIA" + "".join(secrets.choice(upper) for _ in range(16)),
        "aws_secret": secrets.token_urlsafe(30),
        "admin_password": "Adm-" + secrets.token_urlsafe(10),
    }
