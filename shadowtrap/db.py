"""SQLite storage (WAL mode). One connection guarded by a lock."""
import json
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY, protocol TEXT, src_ip TEXT, src_port INTEGER, started REAL, ended REAL,
  username TEXT, password TEXT, client TEXT, commands INTEGER DEFAULT 0,
  severity INTEGER DEFAULT 0, fingerprint TEXT);
CREATE INDEX IF NOT EXISTS ix_sessions_started ON sessions(started);
CREATE INDEX IF NOT EXISTS ix_sessions_ip ON sessions(src_ip);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, ts REAL, session_id TEXT, protocol TEXT, src_ip TEXT, type TEXT,
  summary TEXT, data TEXT, severity INTEGER DEFAULT 0, techniques TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_ip ON events(src_ip);
CREATE INDEX IF NOT EXISTS ix_events_session ON events(session_id);
CREATE TABLE IF NOT EXISTS credentials(
  id INTEGER PRIMARY KEY, ts REAL, src_ip TEXT, protocol TEXT, username TEXT, password TEXT, success INTEGER);
CREATE INDEX IF NOT EXISTS ix_cred_ts ON credentials(ts);
CREATE TABLE IF NOT EXISTS attackers(
  ip TEXT PRIMARY KEY, first_seen REAL, last_seen REAL, score INTEGER DEFAULT 0, events INTEGER DEFAULT 0,
  country TEXT, country_code TEXT, city TEXT, lat REAL, lon REAL, org TEXT, asn TEXT);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY, ts REAL, updated REAL, rule TEXT, title TEXT, severity INTEGER,
  src_ip TEXT, session_id TEXT, evidence TEXT, techniques TEXT, hits INTEGER DEFAULT 1,
  status TEXT DEFAULT 'new', note TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS ix_alerts_updated ON alerts(updated);
CREATE TABLE IF NOT EXISTS artifacts(
  sha256 TEXT PRIMARY KEY, first_seen REAL, last_seen REAL, size INTEGER, hits INTEGER DEFAULT 1,
  source TEXT, name TEXT, src_ip TEXT, session_id TEXT, url TEXT);
CREATE TABLE IF NOT EXISTS iocs(
  value TEXT, kind TEXT, first_seen REAL, last_seen REAL, hits INTEGER DEFAULT 1, src_ip TEXT,
  PRIMARY KEY(value, kind));
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts REAL, user TEXT, ip TEXT, action TEXT);
CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT);
"""


class Database:
    def __init__(self, path):
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.executescript(SCHEMA)

    def execute(self, sql, params=()):
        with self.lock:
            return self.conn.execute(sql, params)

    def rows(self, sql, params=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def one(self, sql, params=()):
        rows = self.rows(sql, params)
        return rows[0] if rows else None

    def scalar(self, sql, params=()):
        with self.lock:
            row = self.conn.execute(sql, params).fetchone()
            return row[0] if row else None

    def secret(self, key, factory):
        """A value generated once per deployment and then kept."""
        value = self.scalar("SELECT value FROM kv WHERE key=?", (key,))
        if value is None:
            value = json.dumps(factory())
            self.execute("INSERT OR IGNORE INTO kv VALUES(?,?)", (key, value))
        return json.loads(value)

    def audit(self, user, ip, action):
        self.execute("INSERT INTO audit(ts,user,ip,action) VALUES(?,?,?,?)", (time.time(), user, ip, action))

    def purge_older_than(self, days):
        if days <= 0:
            return
        cutoff = time.time() - days * 86400
        for sql in ("DELETE FROM events WHERE ts<?", "DELETE FROM credentials WHERE ts<?",
                    "DELETE FROM sessions WHERE started<?", "DELETE FROM alerts WHERE updated<?",
                    "DELETE FROM attackers WHERE last_seen<?", "DELETE FROM iocs WHERE last_seen<?",
                    "DELETE FROM audit WHERE ts<?"):
            self.execute(sql, (cutoff,))

    def close(self):
        with self.lock:
            self.conn.close()
