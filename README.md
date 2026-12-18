# ssh-brute-force-soc-assistant

[English](README.md) | [Français](README.fr.md)

A lightweight Security Operations Center (SOC) assistant for detecting SSH brute-force attacks, written in Python using only the standard library (zero external dependencies). Designed as a cybersecurity portfolio project, it combines a local analysis agent with optional AI-powered reporting via the NVIDIA NIM API and real-time Discord webhook alerts.

## Project overview

`ssh-brute-force-soc-assistant` parses Linux `auth.log` SSH logs, extracts failed authentication attempts, detects brute-force campaigns by IP threshold within a sliding time window, stores incidents in SQLite, and generates a SOC report — either through the NVIDIA NIM API or fully offline. Real-time push alerts to Discord are sent via a native webhook (zero external dependencies).

## Prerequisites

- Python 3 (standard library only — `urllib`, `sqlite3`, `re`, `json`, `logging`, `argparse`, `pathlib`, `datetime`, `collections`, `os`, `time`)
- No external packages (`pip install` is not required)
- Read access to an SSH log file (typically `/var/log/auth.log` or `data/sample_auth.log`)
- Write access to the SQLite database directory

## Installation (step by step)

```bash
# 1. Clone or create the project folder
git clone https://github.com/your-org/ssh-brute-force-soc-assistant.git
cd ssh-brute-force-soc-assistant

# 2. Copy the example environment file (do NOT commit real secrets)
cp .env.example .env
# Edit .env with your own values (SOC_WEBHOOK_URL, LOG_FILE, DB_PATH, etc.)
# Never commit .env containing real secrets — it is ignored by Git via .gitignore

# 3. (Optional) Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate

# 4. Run the assistant (single pass on the sample log)
python3 src/main.py

# 5. Run in real-time watch mode
python3 src/main.py --watch --file /var/log/auth.log --threshold 5 --window 300
```

## Architecture (Mermaid)

```mermaid
flowchart TD
    A[SSH log auth.log] --> B[parser.py]
    B --> C[detector.py]
    C --> D{Sliding window\n+ threshold + allowlist}
    D -->|Alert| E[database.py\nSQLite storage]
    D -->|Alert| F[ai_analyst.py\nMITRE ATT&CK T1110 report]
    D -->|Alert| G[notifier.py\nDiscord webhook]
    E --> H[Incident history]
    F --> I[SOC report offline/online]
    G --> J[Discord channel]
```

## The 6 modules in `src/`

| Module | Role |
|--------|------|
| `parser.py` | Reads the log file with `pathlib` and extracts failed SSH login attempts via regex (`timestamp`, `username`, `ip`). Supports IPv4 and IPv6. Ignores malformed lines. Handles missing files gracefully. |
| `detector.py` | Groups failed logins by source IP, applies a configurable threshold within a sliding time window, applies the allowlist, and generates SOC alerts (`ip`, `attempt_count`, `targeted_users`, `first_seen`, `severity`). |
| `database.py` | Initializes a SQLite database, creates the `incidents` table if missing, saves alerts with parameterized queries, and retrieves recent incidents. |
| `ai_analyst.py` | Anonymizes IPv4/IPv6 addresses, sanitizes alerts, and generates a structured SOC report (offline fallback). Optionally calls NVIDIA NIM API models (`nemotron-3.5-super-vl-120b-a12b`, `llama-3.3-nemotron-super-49b-v1.5`, `llama-3.1-8b-instruct`, `mistral-7b-instruct-v0.3`). |
| `notifier.py` | Sends SOC alerts to a Discord webhook via `urllib.request`. JSON payload with `content` field truncated to 1900 characters. Retry with exponential backoff, HTTP 429 / `Retry-After` handling, 10s network timeout. Webhook URL/token never appears in logs. |
| `main.py` | Chains the full pipeline: read log → extract failures → detect brute force → save to SQLite → display alerts → generate AI/offline report. Supports `--watch` mode for continuous real-time monitoring. |

## Key features

- **Brute-force detection by threshold**: alerts are raised only when an IP exceeds the configurable failure count (default: 5).
- **Sliding time window (`--window`)**: only failures within the last N seconds (default: 300 = 5 minutes) are counted. Expired timestamps are purged, allowing re-alerting after a new burst.
- **SQLite persistence**: incidents stored in a configurable SQLite database with `recorded_at`, `source_ip`, `attempt_count`, `targeted_users`, `first_seen`, `last_seen`, and `severity`.
- **IP anonymization**: last two octets masked before any external transmission (`185.220.XXX.XXX`, `2001:db8::42`).
- **Allowlist (`--allowlist`)**: exclude IPs (comma-separated list or text file) from counting and alerting.
- **MITRE ATT&CK T1110**: offline report explicitly maps detected activity to technique T1110 (Brute Force).
- **Autonomous offline mode**: works without any API key; generates a complete structured SOC report locally.
- **Optional NVIDIA NIM API**: when `NVIDIA_API_KEY` is exported, attempts to generate an AI-powered report using available NVIDIA models.
- **Real-time monitoring (`--watch`)**: polls the log file every 2 seconds, detects new failed logins, raises an alert once per IP when the threshold is crossed, saves to SQLite, and pushes a Discord webhook notification. Detects log rotation/truncation.
- **Discord webhook alerts**: native `urllib.request` POST with JSON `content` field, `User-Agent: curl/8.0`, 1900-character truncation, retry with backoff, HTTP 429 / `Retry-After` handling.

## CLI options (`src/main.py`)

| Option | Description | Default |
|--------|-------------|---------|
| `--watch` | Enables continuous real-time log monitoring | disabled |
| `--file FILE` | Path to the SSH log file | `data/sample_auth.log` |
| `--db DB` | Path to the SQLite database | `data/soc_alerts.db` |
| `--threshold THRESHOLD` | Failed-login threshold before alerting | `5` |
| `--window WINDOW` | Sliding time window in seconds | `300` (5 minutes) |
| `--allowlist ALLOWLIST` | Comma-separated IP list or path to a text file (one IP per line) | disabled |

## Discord webhook configuration

To receive push alerts in Discord:

1. In your Discord server, go to **Server Settings** → **Integrations** → **Webhooks** → **New Webhook**.
2. Copy the webhook URL (looks like `https://discord.com/api/webhooks/...`).
3. Export it as an environment variable:

```bash
export SOC_WEBHOOK_URL="https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN"
```

Or create a local `.env` file (ignored by Git via `.gitignore`):

```bash
cp .env.example .env
# Edit .env and set SOC_WEBHOOK_URL
source .env
```

## Isolated test in /tmp (without modifying Git-tracked files)

Use temporary files in `/tmp` to test without touching the repository:

```bash
# 1. Create a test log with 7 failed attempts from one IP (exceeds default threshold of 5)
cat > /tmp/test_auth.log << 'EOF'
Jan 10 04:20:11 server sshd[1301]: Failed password for root from 198.51.100.34 port 51234 ssh2
Jan 10 04:20:35 server sshd[1302]: Failed password for root from 198.51.100.34 port 51235 ssh2
Jan 10 04:21:00 server sshd[1303]: Failed password for root from 198.51.100.34 port 51236 ssh2
Jan 10 04:21:25 server sshd[1304]: Failed password for root from 198.51.100.34 port 51237 ssh2
Jan 10 04:21:50 server sshd[1305]: Failed password for root from 198.51.100.34 port 51238 ssh2
Jan 10 04:22:15 server sshd[1306]: Failed password for root from 198.51.100.34 port 51239 ssh2
Jan 10 04:22:40 server sshd[1307]: Failed password for root from 198.51.100.34 port 51240 ssh2
EOF

# 2. Run with custom log and database paths in /tmp
python3 src/main.py --watch --file /tmp/test_auth.log --db /tmp/test_alerts.db --threshold 5 --window 300
```

Test with allowlist (IP excluded from alerting):

```bash
python3 src/main.py --file /tmp/test_auth.log --db /tmp/test_alerts.db --threshold 5 --allowlist "198.51.100.34"
```

## Example output (anonymized IPs)

Single pass:

```
2026-12-18T14:20:00Z INFO [ssh-soc-assistant] Nombre de lignes chargees : 7
2026-12-18T14:20:00Z INFO [ssh-soc-assistant] Tentatives d'echec detectees : 7

Alerte(s) SOC détectée(s) : 1
============================================================

[ALERTE #1]
  Adresse IP      : 198.51.100.34
  Nombre d'echecs : 6
  Utilisateurs cibles : root
  Première détection  : Jan 10 04:20:11
  Sévérité        : HIGH
------------------------------------------------------------

2026-12-18T14:20:00Z INFO [ssh-soc-assistant] Incidents sauvegardes dans la base SQLite : 1
2026-12-18T14:20:00Z INFO [ssh-soc-assistant] IPs anonymisees envoyees a l'API IA : ['198.51.100.XXX']
2026-12-18T14:20:00Z INFO [ssh-soc-assistant] Rapport SOC :
RAPPORT SOC HORS-LIGNE
========================
1. Résumé de l'attaque
   - Nombre d'alertes détectées : 1
   - Nombre total de tentatives échouées : 6
   - Adresses IP source (anonymisées) : 198.51.100.XXX
   - Utilisateurs ciblés : root
   - Sévérité maximale : HIGH

2. Technique MITRE ATT&CK
   - T1110 - Brute Force
   - Description : tentatives répétées d'authentification SSH échouées ...

3. Actions de remédiation Linux recommandées
   a) Fail2ban : ...
   b) sshd_config : ...
   c) UFW : ...
```

Watch mode:

```
2026-12-18T14:20:00Z INFO [ssh-soc-assistant] Surveillance de /tmp/test_auth.log (seuil=5, fenêtre=300s, toutes les 2s)
2026-12-18T14:20:00Z WARNING [ssh-soc-assistant] ALERTE TEMPS REEL ip=198.51.100.34 echecs=6 utilisateurs=root severite=HIGH sauvegarde_sqlite=1
2026-12-18T14:20:00Z INFO [ssh-soc-assistant] SOC_WEBHOOK_URL non definie. Notification webhook ignoree.
```

## Automated tests

Run the full test suite (unit + integration, 46 tests):

```bash
python3 -m unittest discover -s tests -v
```

The suite covers:
- **`tests/test_parser.py`**: IPv4/IPv6 parsing, malformed/empty/corrupted lines, case-insensitive detection
- **`tests/test_detector.py`**: threshold logic, sliding window (in/out of window), allowlist (comma list and file), severity levels, unique targeted users
- **`tests/test_notifier.py`**: Discord webhook success (HTTP 204), long-message truncation to 1900 chars, network error retries (URLError/TimeoutError), HTTP 429 rate limit with `Retry-After`, HTTP 403 without retry, webhook URL/token never leaked in logs
- **`tests/test_database.py`**: SQLite table creation, alert insertion, recent alert retrieval, missing database handling
- **`tests/test_integration.py`**: end-to-end pipeline, allowlist from text file, log rotation/truncation detection, watch mode integration

## Linux deployment (`deploy/`)

The `deploy/` directory contains production deployment artifacts:

| File | Purpose |
|------|---------|
| `deploy/ssh-soc-assistant.service` | systemd unit: runs as unprivileged user `soc-assistant`, group `adm` (read `/var/log/auth.log`), `EnvironmentFile=/etc/ssh-soc-assistant/env`, `Restart=on-failure`, `RestartSec=5`, hardening (`NoNewPrivileges=true`, `ProtectSystem=full`, etc.) |
| `deploy/backup_db.sh` | Hot backup of the SQLite database using `sqlite3.Connection.backup` (no corruption), UTC timestamped, keeps the last 7 backups |
| `deploy/install.sh` | Installation script: copies project to `/opt/ssh-brute-force-soc-assistant`, creates `/var/lib/ssh-soc-assistant` and `/etc/ssh-soc-assistant` (chmod 750), installs `.env` (chmod 600), creates `soc-assistant` system user, installs systemd service. Supports `--dry-run`. |

The backup script uses Python's `sqlite3.Connection.backup` for a safe, non-blocking copy of the live database. Local file permissions are not modified by running the assistant itself.

## Known limitations

- **Single-server tool**: designed to monitor one host's `auth.log`; not a distributed SIEM.
- **No automatic IP blocking**: Fail2ban/sshd_config/UFW actions are recommended in the report but not applied automatically, to avoid cutting off legitimate access.
- **sshd log format dependency**: parsing relies on the standard `Failed password ... from <ip> port ... ssh2` syslog format; non-standard sshd configurations may not be parsed.
- **Offline report by default**: without `NVIDIA_API_KEY`, the structured offline report is generated instead of an AI-generated report.

## Security reminder

**Never publish**:
- Real system logs (`/var/log/auth.log` or similar)
- Real personal or internal IP addresses
- A real SQLite database (`soc_alerts.db`)
- A real Discord webhook URL or token

Use the `.env.example` template and `/tmp/` test files for demonstrations.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

Copyright (c) 2026 Yves Kramo.
