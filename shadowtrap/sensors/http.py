"""HTTP honeypot. Runs on its own port, completely separate from the dashboard."""
import asyncio
import hmac
import html
from urllib.parse import parse_qs

from starlette.applications import Starlette
from starlette.responses import HTMLResponse, PlainTextResponse, Response
from starlette.routing import Route

from .. import detection

MAX_BODY = 65536

LOGIN_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><style>
body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#f3f4f6;font:14px system-ui,sans-serif;color:#1f2937}}
form{{background:#fff;padding:32px;width:300px;border-radius:8px;box-shadow:0 2px 16px #0001}}
input,button{{box-sizing:border-box;width:100%;padding:10px;margin-top:12px;border:1px solid #d1d5db;border-radius:4px;font:inherit}}
button{{background:#2563eb;border-color:#2563eb;color:#fff}} p{{color:#b91c1c;margin:12px 0 0}}</style></head>
<body><form method="post" action="{action}"><h2>{title}</h2>
<input name="username" placeholder="Username" required><input name="password" type="password" placeholder="Password" required>
<button>Sign in</button>{error}</form></body></html>"""


def build_app(core):
    settings = core.settings

    async def handle(request):
        ip = request.client.host
        if not core.admit(ip):
            return PlainTextResponse("Too Many Requests", status_code=429)
        session = None
        try:
            body = bytearray()

            async def read_body():
                async for chunk in request.stream():
                    body.extend(chunk[: MAX_BODY - len(body)])
                    if len(body) >= MAX_BODY:
                        break

            try:  # slow senders cannot hold a slot open
                await asyncio.wait_for(read_body(), 20)
            except asyncio.TimeoutError:
                pass
            text = bytes(body).decode("utf-8", "replace")
            path = request.url.path
            target = path + (f"?{request.url.query}" if request.url.query else "")
            headers = dict(list(request.headers.items())[:50])
            headers = {k: v[:1000] for k, v in headers.items()}

            session = core.session("http", ip, request.client.port, headers.get("user-agent", ""))
            session.emit("http.request", f"{request.method} {target}",
                         {"method": request.method, "target": target[:2000], "headers": headers, "body": text[:8000]},
                         detection.analyze_http(request.method, target, headers, text))
            return respond(session, request.method, path, text)
        finally:
            if session:
                session.close()
            core.release(ip)

    def respond(session, method, path, text):
        canaries = core.db.secret("canaries", _canaries)
        lower = path.lower()
        if lower in ("/.env", "/app/.env", "/api/.env"):
            return PlainTextResponse(f"APP_ENV=production\nDB_HOST=127.0.0.1\nDB_USER=app\nDB_PASSWORD={canaries['db_password']}\n"
                                     f"AWS_ACCESS_KEY_ID={canaries['aws_key_id']}\nAWS_SECRET_ACCESS_KEY={canaries['aws_secret']}\n")
        if lower == "/robots.txt":
            return PlainTextResponse("User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n")
        if lower == "/favicon.ico":
            return Response(status_code=404)
        is_login = any(k in lower for k in ("login", "admin", "signin", "wp-admin", "phpmyadmin")) or lower == "/"
        if not is_login:
            return HTMLResponse("<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1>"
                                "</center><hr><center>nginx</center></body></html>", status_code=404)
        error = ""
        if method == "POST":
            form = parse_qs(text, keep_blank_values=True)
            username = (form.get("username") or form.get("log") or form.get("pma_username") or [""])[0]
            password = (form.get("password") or form.get("pwd") or form.get("pma_password") or [""])[0]
            if username or password:
                ok = hmac.compare_digest(password.encode(), canaries["admin_password"].encode())
                session.auth(username, password, ok, "web-form")
                error = "<p>Invalid username or password.</p>"
        return HTMLResponse(LOGIN_PAGE.format(title=html.escape(settings.http_title),
                                              action=html.escape(path, quote=True), error=error))

    methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "PROPFIND", "CONNECT", "TRACE"]

    class Decoy(Starlette):
        pass

    app = Decoy(routes=[Route("/{path:path}", handle, methods=methods)])

    async def with_server_header(scope, receive, send):
        async def patched(message):
            if message["type"] == "http.response.start":
                message["headers"] = list(message["headers"]) + [(b"server", settings.http_server_header.encode())]
            await send(message)

        await app(scope, receive, patched)

    return with_server_header


def _canaries():
    from ..core import new_canaries
    return new_canaries()
