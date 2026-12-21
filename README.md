# ShadowTrap

A self-hosted honeypot platform with a SOC-style console. It exposes decoy services, records what attackers actually do, raises incidents mapped to MITRE ATT&CK, and exports indicators to your firewall or SIEM.

It contains no demo or generated data. An empty console means nothing has connected yet.

## Contents

- [Features](#features)
- [How it works](#how-it-works)
- [Deploy](#deploy)
- [Using the console](#using-the-console)
- [Detection](#detection)
- [Integrations](#integrations)
- [Configuration](#configuration)
- [Operations](#operations)
- [Development](#development)
- [Limitations and responsibilities](#limitations-and-responsibilities)

## Features

| Sensor | Public port (Compose) | What is captured |
|---|---|---|
| SSH | 22 | Credentials, public key fingerprints, interactive and `exec` commands, SFTP/SCP uploads, tunnel requests |
| Telnet | 23 | Credentials and commands |
| HTTP | 80 | Method, path, headers and body of each request, fake login forms, exploit attempts |
| FTP | 21 | Credentials and pre-login commands |
| Redis | 6379 | Commands and written payloads |

- **Emulated Linux shell.** Commands run against an in-memory filesystem. Nothing an attacker types is executed on the host.
- **Canary credentials.** Each deployment generates its own fake secrets and plants them in decoy files and at `/.env`. Using one against a sensor raises a critical incident.
- **Incident management.** Severity, triage status, investigation notes and merging of repeats.
- **Investigation.** Session transcripts, attacker profiles, event hunting and grouping of identical attack scripts into campaigns.
- **Alerting and export.** Telegram, webhook and CEF over syslog; blocklist, CSV, JSON and STIX 2.1 exports.

## How it works

```
 attackers ──► SSH · Telnet · HTTP · FTP · Redis sensors
                              │ events
                              ▼
                  pipeline: detect · score · locate
                     │                 │
                     ▼                 ▼
                  SQLite          notifications
                     │
                     ▼
        console API + live WebSocket  ◄── you (separate port, sign-in required)
```

The console runs on its own port and is never served by the HTTP decoy.

## Deploy

### Requirements

- A dedicated, disposable Linux VM with nothing else of value on it
- Docker Engine with the Compose plugin
- A public IP address, if you want to observe internet traffic

### Steps

1. **Move your real SSH first**, or you will lock yourself out. Allow the new port in your firewall, set `Port 22022` in `/etc/ssh/sshd_config` and restart SSH. On Ubuntu 24.04 also run `sudo systemctl disable --now ssh.socket`, then `sudo systemctl restart ssh`. Confirm you can log in on the new port before closing your current session.

2. Get the code and create your settings file:

   ```bash
   git clone https://github.com/Suryaganthan-R/ShadowTrap.git
   cd ShadowTrap
   cp .env.template .env
   ```

3. Edit `.env` and set `DASHBOARD_PASSWORD` to a long random value.

4. Build and start:

   ```bash
   docker compose up -d --build
   docker compose ps
   ```

5. In your cloud firewall, allow inbound TCP 21, 22, 23, 80 and 6379 from anywhere, and your admin SSH port from your own address only.

6. Open the console through an SSH tunnel and browse to `http://localhost:8000`:

   ```bash
   ssh -p 22022 -L 8000:127.0.0.1:8000 you@your-server
   ```

7. Check that a sensor records you. From another machine run `ssh root@your-server`, try a password three times, type a command, and look under **Sessions**.

**Restrict outbound traffic** to what you use: DNS, HTTP to ip-api.com for GeoIP, and your notification destinations. This limits the damage if a sensor is ever compromised.

### HTTPS instead of a tunnel

Point a DNS name at the server, set these in `.env`, and allow inbound TCP 443:

```ini
CONSOLE_DOMAIN=console.example.com
COOKIE_SECURE=true
TRUST_PROXY=true
```

```bash
docker compose --profile https up -d
```

This puts the console on the public internet, so use a long, unique password.

## Using the console

| Page | Purpose |
|---|---|
| Overview | Totals, timeline by protocol, attack origin map, top usernames, passwords, commands and requests |
| Incidents | Triage: open an incident, add notes, mark it investigating or closed |
| Live monitor | Events as they arrive, with pause |
| Hunting | Search all events by text, IP, protocol, type, severity or technique ID |
| Sessions | Step-by-step transcript of each connection |
| Attackers | Threat score, location, sessions, incidents and credentials per source IP |
| Campaigns | Command sequences repeated across sessions |
| MITRE ATT&CK | Techniques observed; select one to see its events |
| Captured files | Uploaded or written files, with hashes (download needs the administrator role) |
| Threat intelligence | Indicators and exports |
| Sensors and settings | Listener status, health, effective settings, test notification |
| Audit log | Sign-ins, triage changes, exports and downloads (administrator only) |

**Accounts.** The administrator has full access. Setting `VIEWER_PASSWORD` adds a read-only account. Sessions last 8 hours and end when the service restarts. Five failed sign-ins from one address block it for 5 minutes.

The console loads its map library from unpkg.com and map tiles from the tile server, so your browser needs access to both. The rest works without them.

## Detection

Rules live in [shadowtrap/detection.py](shadowtrap/detection.py).

| Severity | Examples |
|---|---|
| Critical | Reverse shell, cryptominer, destructive command, SSH key persistence, download-and-execute, canary reuse, Redis takeover, Log4Shell |
| High | Brute force (8 attempts in 2 minutes), log tampering, password file access, tool download, SSH used as a proxy, captured file |
| Medium | Successful decoy login, permission changes, sudo, admin page probes, known scanners |
| Low | System, user, process and network discovery |

Medium and above create an incident. Repeats of the same rule from the same address within 10 minutes are merged. Each address has a threat score from 0 to 100 that rises with every detection.

## Integrations

All are optional and set in `.env`.

| Destination | Settings |
|---|---|
| Telegram | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` |
| Webhook (JSON with `text` and `alert` fields) | `WEBHOOK_URL` |
| SIEM or log collector (CEF over UDP syslog) | `SYSLOG_HOST`, `SYSLOG_PORT` |

`NOTIFY_MIN_SEVERITY` sets the threshold (`low`, `medium`, `high`, `critical`). Use **Sensors and settings → Send test** to check a channel. Syslog over UDP is unencrypted and unacknowledged, so keep the collector on a private network.

Exports are under **Threat intelligence**, or at `/api/export/{blocklist|csv|json|stix}` for a signed-in user. The blocklist includes addresses with a threat score of 10 or more (`?min_score=` changes it).

## Configuration

Environment variables, or a `.env` file. Start from [.env.template](.env.template). Restart to apply changes: `docker compose up -d`.

### Console

| Variable | Default | Meaning |
|---|---|---|
| `DASHBOARD_USER` | `admin` | Administrator name |
| `DASHBOARD_PASSWORD` | random | If empty, a temporary one is printed at each start |
| `VIEWER_USER` / `VIEWER_PASSWORD` | `viewer` / none | Read-only account |
| `DASHBOARD_BIND` / `DASHBOARD_PORT` | `127.0.0.1` / `8000` | Console listener |
| `COOKIE_SECURE` | `false` | Set `true` behind HTTPS |
| `TRUST_PROXY` | `false` | Take client addresses from your reverse proxy |
| `CONSOLE_DOMAIN` | none | Domain for the Compose HTTPS profile |
| `MAP_TILE_URL` | OpenStreetMap | Map tile template |

### Sensors

| Variable | Default | Meaning |
|---|---|---|
| `SSH_PORT`, `TELNET_PORT`, `HTTP_PORT`, `FTP_PORT`, `REDIS_PORT` | `2222`, `2323`, `8080`, `2121`, `6379` | `0` disables a sensor |
| `SENSOR_BIND` | `0.0.0.0` | Listen address |
| `NODE_ID` | `sensor-01` | Name shown in the console and alerts |
| `DECOY_HOSTNAME` | `srv-prod-01` | Hostname the shell reports |
| `SSH_BANNER` | `OpenSSH_8.9p1 Ubuntu-3ubuntu0.6` | SSH version string |
| `HTTP_SERVER_HEADER` / `HTTP_TITLE` | `nginx/1.24.0 (Ubuntu)` / `Administration Portal` | Web decoy identity |
| `ACCEPT_AFTER` | `3` | A shell login succeeds on the Nth password an address tries |

With Docker Compose, leave the port variables unset and change the `ports:` mappings in `docker-compose.yml` instead.

### Limits and data

| Variable | Default | Meaning |
|---|---|---|
| `MAX_CONNECTIONS` / `MAX_CONNECTIONS_PER_IP` | `500` / `10` | Connection limits |
| `SESSION_TIMEOUT` | `300` | Idle timeout in seconds |
| `MAX_UPLOAD_BYTES` | 10 MiB | Largest file kept |
| `MAX_ARTIFACT_STORE` | 1 GiB | Total captured file storage |
| `MAX_EVENTS` | `2000000` | Older events are removed beyond this |
| `RETENTION_DAYS` | `90` | `0` keeps data by age indefinitely |
| `IGNORE_IPS` | none | Comma-separated addresses that are not recorded |
| `GEOIP_PROVIDER` | `ip-api` | `none` disables lookups |
| `FETCH_PAYLOADS` | `false` | Download files attackers request with `wget` or `curl` |
| `DATA_DIR` | `data` (`/data` in Docker) | Database, keys and captured files |

## Operations

| Task | Command |
|---|---|
| Logs | `docker compose logs -f shadowtrap` |
| Status | `docker compose ps` |
| Update | `git pull`, then `docker compose up -d --build` |
| Stop | `docker compose down` (data is kept) |
| Delete all data | `docker compose down -v` |

**Back up** the database, keys and captured files:

```bash
docker compose stop shadowtrap
docker compose cp shadowtrap:/data ./backup
docker compose start shadowtrap
```

`GET /health` on the console port returns `{"status": "ok"}`.

### Troubleshooting

| Problem | Check |
|---|---|
| Port 22 is already in use | Your real SSH has not moved (step 1) |
| A sensor shows `failed` | Another program holds that port; see the logs |
| Every attacker has the same internal address | Something in front of Docker is replacing source addresses |
| Map is empty | Only public addresses with a successful GeoIP lookup are plotted |
| Console password unknown | Set `DASHBOARD_PASSWORD` in `.env` and run `docker compose up -d` |

## Development

Python 3.12.

```bash
python -m venv venv
. venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
SENSOR_BIND=127.0.0.1 python -m shadowtrap
python -m unittest discover -s tests -t .
```

In PowerShell, set the variable first with `$env:SENSOR_BIND = "127.0.0.1"`. The console is then at `http://127.0.0.1:8000`.

```
shadowtrap/
  __main__.py       startup and shutdown
  config.py         settings
  core.py           event pipeline, scoring, incidents, retention
  detection.py      rules, MITRE mapping, indicator extraction
  shell.py          emulated shell and filesystem
  fetch.py          optional payload download
  integrations.py   GeoIP and notifications
  db.py             SQLite storage
  sensors/          ssh.py, tcp.py (Telnet, FTP, Redis), http.py
  web/              console API, authentication, static UI
tests/              end-to-end tests against real listeners
```

## Limitations and responsibilities

- Captured passwords, payloads and addresses are sensitive and may be personal data. Set retention to match your legal obligations.
- Captured files may be live malware. Analyse them only in an isolated lab.
- `FETCH_PAYLOADS=true` makes your server contact attacker infrastructure. It only connects to public addresses and never runs what it gets.
- The free ip-api.com tier is unencrypted and for non-commercial use only. For commercial use set `GEOIP_PROVIDER=none` or add a licensed provider.
- The public OpenStreetMap tile servers are for light use.
- A determined attacker can identify an emulated (medium-interaction) honeypot.
- It is a single-node design on SQLite.
- It has had no independent security audit or load test. The automated tests have been run on Windows; the Docker build and Linux deployment are not yet verified.
- Run it only on systems and networks you are authorised to use.
