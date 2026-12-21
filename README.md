# ShadowTrap

A self-hosted honeypot platform with a SOC-style console. It exposes decoy services, records what attackers actually do, raises incidents mapped to MITRE ATT&CK, and exports indicators to your firewall or SIEM. It contains no demo or generated data: an empty console means nothing has connected yet.

## Sensors

| Service | Public port (Compose) | What is captured |
|---|---|---|
| SSH | 22 | Credentials, public keys, interactive and `exec` commands, SFTP/SCP uploads, tunnel requests |
| Telnet | 23 | Credentials and commands |
| HTTP | 80 | Every request, headers and body, fake login forms, exploit attempts |
| FTP | 21 | Credentials |
| Redis | 6379 | Commands and written payloads |

The shell is emulated in memory. Nothing an attacker types is executed on the host.

## Console

Overview with live timeline and attack map, incidents with triage status and notes, live monitor, event hunting, session transcripts, attacker profiles, campaign grouping (identical command sequences), MITRE ATT&CK matrix, captured files, indicator export (blocklist, CSV, JSON, STIX 2.1), sensor health and audit log. Administrator and read-only viewer accounts.

Alerts can go to Telegram, a webhook, or a SIEM as CEF over syslog.

**Canary credentials:** each deployment generates unique fake secrets and plants them in the decoy files and `/.env`. If any of them is used against a sensor, a critical incident is raised.

## Deploy (Linux server with Docker)

Use a dedicated, disposable VM with nothing else of value on it.

1. **Move your real SSH first**, or you will lock yourself out. Open the new port in your firewall, set `Port 22022` in `/etc/ssh/sshd_config`, restart SSH (on Ubuntu 24.04 also run `systemctl disable --now ssh.socket`), and confirm you can log in on the new port.
2. Configure and start:
   ```bash
   cp .env.template .env      # set DASHBOARD_PASSWORD
   docker compose up -d --build
   ```
3. Open the console through an SSH tunnel, then browse to `http://localhost:8000`:
   ```bash
   ssh -p 22022 -L 8000:127.0.0.1:8000 you@your-server
   ```
4. In the cloud firewall allow inbound 21, 22, 23, 80 and 6379 from anywhere, and your admin SSH port from your address only.
5. **Restrict outbound traffic** to what you use (DNS, ip-api.com on port 80, and HTTPS to your notification services). This limits damage if a sensor is ever compromised.

### HTTPS instead of a tunnel

Point a DNS name at the server, set `CONSOLE_DOMAIN`, `COOKIE_SECURE=true` and `TRUST_PROXY=true`, then run `docker compose --profile https up -d`. This publishes the console on port 443 to the internet, so use a long unique password.

## Run locally (development)

```bash
python -m venv venv && . venv/bin/activate    # Windows: venv\Scripts\activate
pip install -r requirements.txt
SENSOR_BIND=127.0.0.1 python -m shadowtrap    # console on http://127.0.0.1:8000
python -m unittest discover -s tests -t .
```

## Configuration

All settings are environment variables; see [.env.template](.env.template). A port set to `0` (`SSH_PORT`, `TELNET_PORT`, `HTTP_PORT`, `FTP_PORT`, `REDIS_PORT`) disables that sensor.

## Before you rely on it

- Captured passwords, payloads and attacker addresses are sensitive and may be personal data. Set retention to match your legal obligations.
- Files under captured artifacts may be live malware. Analyse them only in an isolated lab.
- `FETCH_PAYLOADS=true` makes your server contact attacker infrastructure. It only connects to public addresses and never runs what it gets.
- The free ip-api.com tier is for non-commercial use and is unencrypted. For commercial use set `GEOIP_PROVIDER=none` or add a licensed provider.
- Map tiles come from OpenStreetMap, whose public servers are for light use. The console also loads Leaflet from unpkg.com.
- An emulated (medium-interaction) honeypot can be identified by a determined attacker.
- It is a single-node design on SQLite. It has had no independent security audit or load test.

## Layout

```
shadowtrap/
  __main__.py      startup and shutdown
  core.py          event pipeline, scoring, incidents
  detection.py     rules and MITRE mapping
  shell.py         emulated shell and filesystem
  sensors/         ssh.py, tcp.py (Telnet, FTP, Redis), http.py
  web/             console API, authentication, static UI
tests/             end-to-end tests against real listeners
```
