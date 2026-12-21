"""All settings come from environment variables (or a .env file)."""
import os
from dataclasses import dataclass, field
from pathlib import Path


def load_env_file(path=".env"):
    file = Path(path)
    if not file.is_file():
        return
    for line in file.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _str(name, default=""):
    return os.getenv(name, "").strip() or default


def _int(name, default):
    return int(_str(name, str(default)))


def _bool(name, default=False):
    return _str(name, "true" if default else "false").lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    data_dir: Path = Path("data")
    node_id: str = "sensor-01"

    bind: str = "0.0.0.0"
    ssh_port: int = 2222          # 0 disables a sensor
    telnet_port: int = 2323
    http_port: int = 8080
    ftp_port: int = 2121
    redis_port: int = 6379

    dashboard_bind: str = "127.0.0.1"
    dashboard_port: int = 8000
    admin_user: str = "admin"
    admin_password: str = ""
    viewer_user: str = "viewer"
    viewer_password: str = ""
    cookie_secure: bool = False

    hostname: str = "srv-prod-01"
    ssh_banner: str = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
    http_server_header: str = "nginx/1.24.0 (Ubuntu)"
    http_title: str = "Administration Portal"
    accept_after: int = 3         # shell login succeeds on the Nth password tried (per IP)

    max_connections: int = 500
    max_connections_per_ip: int = 10
    session_timeout: int = 300
    max_upload_bytes: int = 10 * 1024 * 1024

    geoip_provider: str = "ip-api"   # "ip-api" or "none"
    fetch_payloads: bool = False
    map_tile_url: str = "https://tile.openstreetmap.org/{z}/{x}/{y}.png"
    retention_days: int = 90
    max_artifact_store: int = 1024 * 1024 * 1024
    max_events: int = 2_000_000
    trust_proxy: bool = False

    telegram_token: str = ""
    telegram_chat_id: str = ""
    webhook_url: str = ""
    syslog_host: str = ""
    syslog_port: int = 514
    notify_min_severity: str = "high"

    ignore_ips: set = field(default_factory=set)

    @classmethod
    def from_env(cls):
        load_env_file()
        d = cls()
        return cls(
            data_dir=Path(_str("DATA_DIR", "data")),
            node_id=_str("NODE_ID", d.node_id),
            bind=_str("SENSOR_BIND", d.bind),
            ssh_port=_int("SSH_PORT", d.ssh_port),
            telnet_port=_int("TELNET_PORT", d.telnet_port),
            http_port=_int("HTTP_PORT", d.http_port),
            ftp_port=_int("FTP_PORT", d.ftp_port),
            redis_port=_int("REDIS_PORT", d.redis_port),
            dashboard_bind=_str("DASHBOARD_BIND", d.dashboard_bind),
            dashboard_port=_int("DASHBOARD_PORT", d.dashboard_port),
            admin_user=_str("DASHBOARD_USER", d.admin_user),
            admin_password=_str("DASHBOARD_PASSWORD"),
            viewer_user=_str("VIEWER_USER", d.viewer_user),
            viewer_password=_str("VIEWER_PASSWORD"),
            cookie_secure=_bool("COOKIE_SECURE"),
            hostname=_str("DECOY_HOSTNAME", d.hostname),
            ssh_banner=_str("SSH_BANNER", d.ssh_banner),
            http_server_header=_str("HTTP_SERVER_HEADER", d.http_server_header),
            http_title=_str("HTTP_TITLE", d.http_title),
            accept_after=_int("ACCEPT_AFTER", d.accept_after),
            max_connections=_int("MAX_CONNECTIONS", d.max_connections),
            max_connections_per_ip=_int("MAX_CONNECTIONS_PER_IP", d.max_connections_per_ip),
            session_timeout=_int("SESSION_TIMEOUT", d.session_timeout),
            max_upload_bytes=_int("MAX_UPLOAD_BYTES", d.max_upload_bytes),
            geoip_provider=_str("GEOIP_PROVIDER", d.geoip_provider).lower(),
            fetch_payloads=_bool("FETCH_PAYLOADS"),
            map_tile_url=_str("MAP_TILE_URL", d.map_tile_url),
            retention_days=_int("RETENTION_DAYS", d.retention_days),
            max_artifact_store=_int("MAX_ARTIFACT_STORE", d.max_artifact_store),
            max_events=_int("MAX_EVENTS", d.max_events),
            trust_proxy=_bool("TRUST_PROXY"),
            telegram_token=_str("TELEGRAM_BOT_TOKEN"),
            telegram_chat_id=_str("TELEGRAM_CHAT_ID"),
            webhook_url=_str("WEBHOOK_URL"),
            syslog_host=_str("SYSLOG_HOST"),
            syslog_port=_int("SYSLOG_PORT", d.syslog_port),
            notify_min_severity=_str("NOTIFY_MIN_SEVERITY", d.notify_min_severity).lower(),
            ignore_ips={x.strip() for x in _str("IGNORE_IPS").split(",") if x.strip()},
        )
