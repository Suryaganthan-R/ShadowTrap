"""Analyst console API and static UI."""
import asyncio
import csv
import io
import json
import shutil
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field

from .. import __version__, detection
from .auth import COOKIE_NAME, SESSION_TTL, Auth

STATIC = Path(__file__).parent / "static"

CSP = ("default-src 'self'; script-src 'self' https://unpkg.com; style-src 'self' 'unsafe-inline' https://unpkg.com; "
       "img-src 'self' data: {tiles}; connect-src 'self'; frame-ancestors 'none'; "
       "base-uri 'none'; form-action 'self'")


class LoginBody(BaseModel):
    username: str = Field(max_length=128)
    password: str = Field(max_length=256)


class AlertUpdate(BaseModel):
    status: str = Field(pattern="^(new|investigating|closed)$")
    note: str = Field(default="", max_length=2000)


def build_app(core):
    db, settings = core.db, core.settings
    auth = Auth(settings)
    tiles = urlsplit(settings.map_tile_url)
    csp = CSP.replace("{tiles}", f"{tiles.scheme}://{tiles.netloc.replace('{s}', '*')}")
    app = FastAPI(title="ShadowTrap Console", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def security(request: Request, call_next):
        # Cross-site writes are refused even if a browser were to send the cookie.
        if request.method not in ("GET", "HEAD"):
            origin = request.headers.get("origin")
            if origin and urlsplit(origin).netloc != request.headers.get("host"):
                return PlainTextResponse("Cross-origin request refused", status_code=403)
        response = await call_next(request)
        response.headers.update({
            "Content-Security-Policy": csp, "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})
        return response

    def viewer(request: Request):
        user = auth.user(request)
        if not user:
            raise HTTPException(401, "Sign in required")
        return user

    def admin(request: Request, user=Depends(viewer)):
        if user[1] != "admin":
            raise HTTPException(403, "Administrator role required")
        return user

    def since(hours):
        return 0 if hours <= 0 else time.time() - min(hours, 24 * 3650) * 3600

    def page(limit, offset):
        return max(1, min(limit, 500)), max(0, offset)

    def client_ip(request):
        forwarded = request.headers.get("x-forwarded-for")
        if settings.trust_proxy and forwarded:  # the last entry is the one our proxy added
            return forwarded.split(",")[-1].strip()[:64]
        return request.client.host if request.client else "?"

    # ---- static ----
    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/static/{name}")
    def static(name: str):
        if name not in ("app.js", "app.css"):
            raise HTTPException(404)
        return FileResponse(STATIC / name)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    # ---- auth ----
    @app.post("/api/login")
    def login(body: LoginBody, request: Request, response: Response):
        ip = client_ip(request)
        if auth.locked(ip):
            raise HTTPException(429, "Too many failed attempts. Try again in a few minutes.")
        token = auth.login(ip, body.username, body.password)
        if not token:
            db.audit(body.username[:64], ip, "failed sign-in")
            raise HTTPException(401, "Invalid username or password")
        db.audit(body.username, ip, "signed in")
        response.set_cookie(COOKIE_NAME, token, max_age=SESSION_TTL, httponly=True, samesite="strict",
                            secure=settings.cookie_secure)
        return {"user": body.username, "role": auth.users[body.username][2]}

    @app.post("/api/logout")
    def logout(request: Request, response: Response, user=Depends(viewer)):
        auth.logout(request)
        response.delete_cookie(COOKIE_NAME)
        db.audit(user[0], client_ip(request), "signed out")
        return {"ok": True}

    @app.get("/api/me")
    def me(user=Depends(viewer)):
        return {"user": user[0], "role": user[1], "node": settings.node_id, "version": __version__,
                "tiles": settings.map_tile_url}

    # ---- overview ----
    @app.get("/api/overview", dependencies=[Depends(viewer)])
    def overview(hours: float = 24):
        start = since(hours)
        if not start:
            start = db.scalar("SELECT MIN(ts) FROM events") or time.time() - 3600
        span = max(time.time() - start, 3600)
        bucket = next((b for b in (60, 300, 900, 3600, 10800, 86400) if span / b <= 96), 604800)
        one = lambda sql: db.scalar(sql, (start,)) or 0
        top = lambda sql: db.rows(sql, (start,))
        return {
            "totals": {
                "events": one("SELECT COUNT(*) FROM events WHERE ts>=?"),
                "sessions": one("SELECT COUNT(*) FROM sessions WHERE started>=?"),
                "attackers": one("SELECT COUNT(*) FROM attackers WHERE last_seen>=?"),
                "logins": one("SELECT COUNT(*) FROM credentials WHERE ts>=?"),
                "commands": one("SELECT COUNT(*) FROM events WHERE ts>=? AND type='command'"),
                "artifacts": one("SELECT COUNT(*) FROM artifacts WHERE last_seen>=?"),
                "open_alerts": db.scalar("SELECT COUNT(*) FROM alerts WHERE status!='closed'"),
            },
            "bucket": bucket, "start": start, "end": time.time(),
            "timeline": db.rows("SELECT CAST(ts/? AS INTEGER)*? AS t, protocol, COUNT(*) AS n FROM events "
                                "WHERE ts>=? GROUP BY t, protocol ORDER BY t", (bucket, bucket, start)),
            "severity": top("SELECT severity, COUNT(*) AS n FROM alerts WHERE updated>=? GROUP BY severity"),
            "protocols": top("SELECT protocol AS name, COUNT(*) AS n FROM sessions WHERE started>=? GROUP BY protocol ORDER BY n DESC"),
            "usernames": top("SELECT username AS name, COUNT(*) AS n FROM credentials WHERE ts>=? GROUP BY username ORDER BY n DESC LIMIT 8"),
            "passwords": top("SELECT password AS name, COUNT(*) AS n FROM credentials WHERE ts>=? GROUP BY password ORDER BY n DESC LIMIT 8"),
            "commands": top("SELECT summary AS name, COUNT(*) AS n FROM events WHERE ts>=? AND type='command' GROUP BY summary ORDER BY n DESC LIMIT 8"),
            "paths": top("SELECT summary AS name, COUNT(*) AS n FROM events WHERE ts>=? AND type='http.request' GROUP BY summary ORDER BY n DESC LIMIT 8"),
            "countries": top("SELECT country AS name, COUNT(*) AS n FROM attackers WHERE last_seen>=? AND country IS NOT NULL GROUP BY country ORDER BY n DESC LIMIT 8"),
            "locations": top("SELECT ip, country, city, lat, lon, score FROM attackers WHERE last_seen>=? AND lat IS NOT NULL ORDER BY last_seen DESC LIMIT 500"),
        }

    # ---- incidents ----
    @app.get("/api/alerts", dependencies=[Depends(viewer)])
    def alerts(hours: float = 0, status: str = "", severity: int = 0, q: str = "", limit: int = 100, offset: int = 0):
        where, args = ["updated>=?", "severity>=?"], [since(hours), severity]
        if status == "open":
            where.append("status!='closed'")
        elif status:
            where.append("status=?")
            args.append(status)
        if q:
            where.append("(title LIKE ? OR src_ip LIKE ? OR evidence LIKE ?)")
            args += [f"%{q}%"] * 3
        clause = " AND ".join(where)
        return {"total": db.scalar(f"SELECT COUNT(*) FROM alerts WHERE {clause}", args),
                "items": db.rows(f"SELECT * FROM alerts WHERE {clause} ORDER BY updated DESC LIMIT ? OFFSET ?",
                                 [*args, *page(limit, offset)])}

    @app.patch("/api/alerts/{alert_id}")
    def update_alert(alert_id: int, body: AlertUpdate, request: Request, user=Depends(admin)):
        if not db.execute("UPDATE alerts SET status=?, note=? WHERE id=?", (body.status, body.note, alert_id)).rowcount:
            raise HTTPException(404, "No such incident")
        db.audit(user[0], client_ip(request), f"incident {alert_id} -> {body.status}")
        return {"ok": True}

    # ---- hunting ----
    @app.get("/api/events", dependencies=[Depends(viewer)])
    def events(hours: float = 24, q: str = "", ip: str = "", protocol: str = "", type: str = "",
               severity: int = 0, limit: int = 100, offset: int = 0):
        where, args = ["ts>=?", "severity>=?"], [since(hours), severity]
        for column, value in (("src_ip", ip), ("protocol", protocol), ("type", type)):
            if value:
                where.append(f"{column}=?")
                args.append(value)
        if q:
            where.append("(summary LIKE ? OR data LIKE ? OR src_ip LIKE ? OR techniques LIKE ?)")
            args += [f"%{q}%"] * 4
        clause = " AND ".join(where)
        return {"total": db.scalar(f"SELECT COUNT(*) FROM events WHERE {clause}", args),
                "items": db.rows(f"SELECT * FROM events WHERE {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                                 [*args, *page(limit, offset)])}

    @app.get("/api/sessions", dependencies=[Depends(viewer)])
    def sessions(hours: float = 24, q: str = "", protocol: str = "", limit: int = 100, offset: int = 0):
        where, args = ["started>=?"], [since(hours)]
        if protocol:
            where.append("protocol=?")
            args.append(protocol)
        if q:
            where.append("(src_ip LIKE ? OR username LIKE ? OR client LIKE ? OR fingerprint LIKE ?)")
            args += [f"%{q}%"] * 4
        clause = " AND ".join(where)
        return {"total": db.scalar(f"SELECT COUNT(*) FROM sessions WHERE {clause}", args),
                "items": db.rows(f"SELECT * FROM sessions WHERE {clause} ORDER BY started DESC LIMIT ? OFFSET ?",
                                 [*args, *page(limit, offset)])}

    @app.get("/api/sessions/{session_id}", dependencies=[Depends(viewer)])
    def session_detail(session_id: str):
        row = db.one("SELECT * FROM sessions WHERE id=?", (session_id,))
        if not row:
            raise HTTPException(404, "No such session")
        return {"session": row,
                "events": db.rows("SELECT * FROM events WHERE session_id=? ORDER BY id LIMIT 1000", (session_id,))}

    @app.get("/api/attackers", dependencies=[Depends(viewer)])
    def attackers(hours: float = 0, q: str = "", limit: int = 100, offset: int = 0):
        where, args = ["last_seen>=?"], [since(hours)]
        if q:
            where.append("(ip LIKE ? OR country LIKE ? OR org LIKE ?)")
            args += [f"%{q}%"] * 3
        clause = " AND ".join(where)
        return {"total": db.scalar(f"SELECT COUNT(*) FROM attackers WHERE {clause}", args),
                "items": db.rows(f"SELECT * FROM attackers WHERE {clause} ORDER BY score DESC, last_seen DESC LIMIT ? OFFSET ?",
                                 [*args, *page(limit, offset)])}

    @app.get("/api/attackers/{ip}", dependencies=[Depends(viewer)])
    def attacker(ip: str):
        row = db.one("SELECT * FROM attackers WHERE ip=?", (ip,))
        if not row:
            raise HTTPException(404, "No such attacker")
        return {"attacker": row,
                "sessions": db.rows("SELECT * FROM sessions WHERE src_ip=? ORDER BY started DESC LIMIT 50", (ip,)),
                "alerts": db.rows("SELECT * FROM alerts WHERE src_ip=? ORDER BY updated DESC LIMIT 50", (ip,)),
                "credentials": db.rows("SELECT username, password, COUNT(*) AS n FROM credentials WHERE src_ip=? "
                                       "GROUP BY username, password ORDER BY n DESC LIMIT 50", (ip,))}

    @app.get("/api/campaigns", dependencies=[Depends(viewer)])
    def campaigns(hours: float = 0):
        """Identical command sequences seen from more than one session."""
        return db.rows("""
            WITH c AS (SELECT fingerprint, COUNT(*) AS sessions, COUNT(DISTINCT src_ip) AS sources,
                       MIN(started) AS first_seen, MAX(started) AS last_seen, MAX(severity) AS severity, MIN(id) AS example
                       FROM sessions WHERE fingerprint IS NOT NULL AND started>=? GROUP BY fingerprint HAVING COUNT(*)>1)
            SELECT c.*, (SELECT summary FROM events e WHERE e.session_id=c.example AND e.type='command'
                         ORDER BY e.id LIMIT 1) AS sample
            FROM c ORDER BY sources DESC, sessions DESC LIMIT 100""", (since(hours),))

    @app.get("/api/mitre", dependencies=[Depends(viewer)])
    def mitre(hours: float = 24):
        counts = {}
        for row in db.rows("SELECT techniques, COUNT(*) AS n FROM events WHERE ts>=? AND techniques!='' GROUP BY techniques",
                           (since(hours),)):
            for technique in row["techniques"].split(","):
                counts[technique] = counts.get(technique, 0) + row["n"]
        return [{"id": tid, "tactic": tactic, "name": name, "count": counts.get(tid, 0)}
                for tid, (tactic, name) in detection.TECHNIQUES.items()]

    # ---- artifacts and intelligence ----
    @app.get("/api/artifacts", dependencies=[Depends(viewer)])
    def artifacts():
        return db.rows("SELECT * FROM artifacts ORDER BY last_seen DESC LIMIT 500")

    @app.get("/api/artifacts/{sha}/download")
    def download_artifact(sha: str, request: Request, user=Depends(admin)):
        if len(sha) != 64 or not all(c in "0123456789abcdef" for c in sha):
            raise HTTPException(404)
        path = settings.data_dir / "artifacts" / sha
        if not path.is_file():
            raise HTTPException(404, "File not found")
        db.audit(user[0], client_ip(request), f"downloaded artifact {sha}")
        return FileResponse(path, media_type="application/octet-stream", filename=f"{sha}.malware")

    @app.get("/api/iocs", dependencies=[Depends(viewer)])
    def iocs(limit: int = 500):
        return db.rows("SELECT * FROM iocs ORDER BY last_seen DESC LIMIT ?", (max(1, min(limit, 5000)),))

    def indicators(min_score):
        items = [{"kind": "ip", "value": r["ip"], "score": r["score"], "first_seen": r["first_seen"],
                  "last_seen": r["last_seen"], "context": "attacked honeypot"}
                 for r in db.rows("SELECT * FROM attackers WHERE score>=? ORDER BY score DESC", (min_score,))]
        items += [{"kind": r["kind"], "value": r["value"], "score": None, "first_seen": r["first_seen"],
                   "last_seen": r["last_seen"], "context": "referenced by attacker"}
                  for r in db.rows("SELECT * FROM iocs ORDER BY last_seen DESC LIMIT 5000")]
        items += [{"kind": "sha256", "value": r["sha256"], "score": None, "first_seen": r["first_seen"],
                   "last_seen": r["last_seen"], "context": "captured file"} for r in db.rows("SELECT * FROM artifacts")]
        return items

    @app.get("/api/export/{fmt}")
    def export(fmt: str, request: Request, min_score: int = 10, user=Depends(viewer)):
        def attachment(content, media, name):
            return Response(content, media_type=media, headers={"Content-Disposition": f'attachment; filename="{name}"'})

        db.audit(user[0], client_ip(request), f"exported {fmt}")
        if fmt == "blocklist":
            ips = db.rows("SELECT ip FROM attackers WHERE score>=? ORDER BY ip", (min_score,))
            return attachment("".join(r["ip"] + "\n" for r in ips), "text/plain", "blocklist.txt")
        if fmt == "json":
            return attachment(json.dumps(indicators(min_score), indent=2), "application/json", "indicators.json")
        if fmt == "csv":
            out = io.StringIO()
            writer = csv.DictWriter(out, ["kind", "value", "score", "first_seen", "last_seen", "context"])
            writer.writeheader()
            for item in indicators(min_score):
                value = str(item["value"])
                if value.startswith(("=", "+", "-", "@", "\t", "\r")):  # spreadsheet formula injection
                    value = "'" + value
                writer.writerow({**item, "value": value})
            return attachment(out.getvalue(), "text/csv", "indicators.csv")
        if fmt == "stix":
            stamp = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
            kinds = {"ip": "ipv4-addr:value", "url": "url:value", "sha256": "file:hashes.'SHA-256'"}
            objects = []
            for item in indicators(min_score):
                prop = kinds[item["kind"]]
                if item["kind"] == "ip" and ":" in item["value"]:
                    prop = "ipv6-addr:value"
                value = item["value"].replace("\\", "\\\\").replace("'", "\\'")
                objects.append({
                    "type": "indicator", "spec_version": "2.1",
                    "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, item['kind'] + item['value'])}",
                    "created": stamp(item["first_seen"]), "modified": stamp(item["last_seen"]),
                    "valid_from": stamp(item["first_seen"]), "name": item["context"],
                    "pattern": f"[{prop} = '{value}']", "pattern_type": "stix"})
            bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
            return attachment(json.dumps(bundle, indent=2), "application/json", "indicators.stix.json")
        raise HTTPException(404, "Unknown export format")

    # ---- operations ----
    @app.get("/api/system", dependencies=[Depends(viewer)])
    def system():
        disk = shutil.disk_usage(settings.data_dir)
        return {
            "sensors": core.sensors, "node": settings.node_id, "version": __version__,
            "uptime": time.time() - core.started, "queue": core.queue.qsize(), "dropped": core.dropped,
            "connections": sum(core.active.values()), "disk_free": disk.free, "disk_total": disk.total,
            "database_bytes": sum(f.stat().st_size for f in settings.data_dir.glob("shadowtrap.db*")),
            "notifications": core.notifier.channels,
            "config": {"Login accepted on attempt": settings.accept_after, "Retention (days)": settings.retention_days,
                       "GeoIP provider": settings.geoip_provider, "Payload fetching": settings.fetch_payloads,
                       "Max connections per IP": settings.max_connections_per_ip,
                       "Notify from severity": settings.notify_min_severity,
                       "Ignored IPs": ", ".join(sorted(settings.ignore_ips)) or "none"},
        }

    @app.post("/api/system/test-notification")
    async def test_notification(request: Request, user=Depends(admin)):
        db.audit(user[0], client_ip(request), "sent test notification")
        return await core.notifier.send({"rule": "test", "title": "Notification test from ShadowTrap console",
                                         "severity": 1, "src_ip": "-", "evidence": f"Requested by {user[0]}"})

    @app.get("/api/audit", dependencies=[Depends(admin)])
    def audit():
        return db.rows("SELECT * FROM audit ORDER BY id DESC LIMIT 500")

    # ---- live feed ----
    @app.websocket("/ws")
    async def live(websocket: WebSocket):
        origin = websocket.headers.get("origin")
        if not auth.user(websocket) or (origin and urlsplit(origin).netloc != websocket.headers.get("host")):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        queue = asyncio.Queue(maxsize=500)
        core.subscribers.add(queue)

        async def push():
            while auth.user(websocket):
                try:
                    await websocket.send_json(await asyncio.wait_for(queue.get(), 20))
                except asyncio.TimeoutError:
                    await websocket.send_json({"kind": "ping"})
            await websocket.close(code=1008)

        sender = asyncio.create_task(push())
        try:
            while True:
                await websocket.receive_text()
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            sender.cancel()
            core.subscribers.discard(queue)

    return app
