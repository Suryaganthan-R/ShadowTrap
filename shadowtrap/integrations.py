"""Outbound integrations: GeoIP lookup and alert notifications (stdlib only)."""
import asyncio
import ipaddress
import json
import logging
import socket
import urllib.request

from .detection import SEVERITY

log = logging.getLogger("shadowtrap")


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _get_json(url, payload=None, timeout=6):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "User-Agent": "sensor"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read(65536)


async def geolocate(ip, provider):
    """Real lookup or nothing. Unknown locations stay unknown."""
    if provider != "ip-api" or not is_public(ip):
        return None
    url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,lat,lon,org,as"
    try:
        data = json.loads(await asyncio.to_thread(_get_json, url))
    except Exception as exc:
        log.warning("GeoIP lookup failed for %s: %s", ip, exc)
        return None
    if data.get("status") != "success":
        return None
    return {"country": data.get("country"), "country_code": data.get("countryCode"), "city": data.get("city"),
            "lat": data.get("lat"), "lon": data.get("lon"), "org": data.get("org"), "asn": data.get("as")}


class Notifier:
    def __init__(self, settings):
        self.s = settings

    @property
    def channels(self):
        return {
            "telegram": bool(self.s.telegram_token and self.s.telegram_chat_id),
            "webhook": bool(self.s.webhook_url),
            "syslog": bool(self.s.syslog_host),
        }

    def _cef(self, alert):
        def esc(value):
            return str(value).replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", " ")

        title = alert["title"].replace("|", "/")
        return (f"<134>CEF:0|ShadowTrap|Honeypot|2.0|{alert['rule']}|{title}|{alert['severity'] * 2 + 2}|"
                f"src={esc(alert['src_ip'])} dvchost={esc(self.s.node_id)} msg={esc(alert['evidence'][:900])}")

    async def send(self, alert):
        """Returns {channel: "ok" | error text}."""
        text = (f"[{SEVERITY[alert['severity']].upper()}] {alert['title']}\n"
                f"Source: {alert['src_ip']}\nSensor: {self.s.node_id}\n{alert['evidence'][:600]}")
        jobs = {}
        if self.channels["telegram"]:
            url = f"https://api.telegram.org/bot{self.s.telegram_token}/sendMessage"
            jobs["telegram"] = asyncio.to_thread(_get_json, url, {"chat_id": self.s.telegram_chat_id, "text": text})
        if self.channels["webhook"]:
            jobs["webhook"] = asyncio.to_thread(_get_json, self.s.webhook_url, {"text": text, "alert": alert})
        if self.channels["syslog"]:
            jobs["syslog"] = asyncio.to_thread(self._syslog, self._cef(alert))
        results = {}
        for name, outcome in zip(jobs, await asyncio.gather(*jobs.values(), return_exceptions=True)):
            if isinstance(outcome, Exception):
                # Never log the URL: it can contain a bot token or webhook secret.
                results[name] = type(outcome).__name__
                log.warning("%s notification failed: %s", name, type(outcome).__name__)
            else:
                results[name] = "ok"
        return results

    def _syslog(self, message):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(message.encode()[:2048], (self.s.syslog_host, self.s.syslog_port))
