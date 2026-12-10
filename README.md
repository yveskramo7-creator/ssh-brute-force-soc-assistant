# ssh-brute-force-soc-assistant

[English](README.md) | [Français](README.fr.md)

A lightweight Security Operations Center (SOC) assistant for detecting SSH brute-force attacks, written in Python. Designed as a cybersecurity portfolio project, it combines a local analysis agent with optional AI-powered reporting via the NVIDIA NIM API and real-time Discord webhook alerts.

## Project overview

`ssh-brute-force-soc-assistant` parses Linux `auth.log` SSH logs, extracts failed authentication attempts, detects brute-force campaigns by IP threshold, stores incidents in SQLite, and generates a SOC report — either through the NVIDIA NIM API or fully offline. Version 2 adds continuous real-time monitoring (`--watch`), configurable SQLite persistence, and push alerts to Discord via a native webhook (zero external dependencies).

The architecture is **hybrid**:

- **Local agent** (`src/` modules): log parsing, regex extraction, threshold detection, SQLite persistence, IP anonymization, offline report generation, and Discord webhook notification.
- **AI analysis layer** (optional): NVIDIA NIM API (`nemotron-3.5-super-vl-120b-a12b`, etc.) for natural-language SOC reporting when `NVIDIA_API_KEY` is available.

## Architecture

```
ssh-brute-force-soc-assistant/
├── .gitignore
├── README.md
├── README.fr.md
├── data/
│   └── sample_auth.log
└── src/
    ├── main.py          # Entry point: orchestrates the pipeline (normal or --watch mode)
    ├── parser.py        # Log reading + regex extraction of failed logins
    ├── detector.py      # Brute-force detection by threshold + alert display
    ├── database.py      # SQLite initialization, save + read incidents
    ├── ai_analyst.py    # IP anonymization, offline report, NVIDIA API client
    └── notifier.py      # Discord webhook notification (JSON content, 1900-char truncation, HTTP error handling)
```

## The 6 modules in `src/`

| Module | Role |
|--------|------|
| `parser.py` | Reads the log file with `pathlib` and extracts failed SSH login attempts via regex (`timestamp`, `username`, `ip`). Handles missing files gracefully. |
| `detector.py` | Groups failed logins by source IP, applies a configurable threshold (default: 5), and generates SOC alerts (`ip`, `attempt_count`, `targeted_users`, `first_seen`, `severity`). Displays alerts in the terminal. |
| `database.py` | Initializes a SQLite database (`data/soc_alerts.db`), creates the `incidents` table if missing, saves alerts with parameterized queries, and retrieves recent incidents. |
| `ai_analyst.py` | Anonymizes IPv4 addresses (masks last two octets, e.g. `185.220.101.34` → `185.220.XXX.XXX`), sanitizes alerts, and generates a SOC report. Tries NVIDIA NIM models (`nemotron-3.5-super-vl-120b-a12b`, `llama-3.3-nemotron-super-49b-v1.5`, `llama-3.1-8b-instruct`, `mistral-7b-instruct-v0.3`) sequentially. Falls back to a structured **offline report** if no API key is set or all models return HTTP errors. |
| `notifier.py` | Sends SOC alerts to a Discord webhook via `urllib.request` (zero dependencies). Builds a JSON payload with a `content` field truncated to 1900 characters to respect Discord's 2000-character limit. Handles `SOC_WEBHOOK_URL` absence and HTTP errors gracefully. |
| `main.py` | Chains the full pipeline: read log → extract failures → detect brute force → save to SQLite → display alerts → generate AI/offline report. Supports `--watch` mode for continuous real-time monitoring. |

## Key features

- **Brute-force detection by threshold**: alerts are raised only when an IP exceeds the configurable failure count (default: 5).
- **SQLite persistence**: incidents stored in a configurable SQLite database with `recorded_at`, `source_ip`, `attempt_count`, `targeted_users`, `first_seen`, `last_seen`, and `severity`.
- **IP anonymization**: last two octets masked before any external transmission (`185.220.XXX.XXX`).
- **MITRE ATT&CK T1110**: offline report explicitly maps detected activity to technique T1110 (Brute Force).
- **Autonomous offline mode**: works without any API key; generates a complete structured SOC report locally.
- **Optional NVIDIA NIM API**: when `NVIDIA_API_KEY` is exported, attempts to generate an AI-powered report using available NVIDIA models.
- **Real-time monitoring (`--watch`)**: polls the log file every 2 seconds, detects new failed logins, raises an alert once per IP when the threshold is crossed, saves to SQLite, and pushes a Discord webhook notification.
- **Discord webhook alerts**: native `urllib.request` POST with JSON `content` field, `User-Agent: curl/8.0`, 1900-character truncation, and detailed HTTP error reporting.

## What's new in v2

- **Continuous real-time monitoring** (`--watch`): watches the log file every 2 seconds, detects newly appended lines, and triggers alerts as soon as an IP crosses the threshold.
- **IP deduplication**: only one notification is sent per IP address, even if the threshold remains exceeded on subsequent polls.
- **Configurable SQLite persistence**: database path is configurable via `--db` (default: `data/soc_alerts.db`).
- **Incident SOC report**: every alert generates a structured SOC report including attack summary, MITRE ATT&CK T1110 mapping, and three Linux remediation actions (Fail2ban, `sshd_config`, UFW).
- **Native Discord webhook push**: alerts are pushed to Discord via `urllib.request` with no external dependencies.

## Installation (Ubuntu)

```bash
# 1. Clone or create the project folder
mkdir -p ssh-brute-force-soc-assistant && cd ssh-brute-force-soc-assistant

# 2. Create the directory structure
mkdir -p data src

# 3. Copy the source files: parser.py, detector.py, database.py, ai_analyst.py,
#    notifier.py, main.py and data/sample_auth.log into the project.

# 4. (Optional) Create a virtual environment
python3 -m venv venv
source venv/bin/activate

# 5. Run the assistant (single pass)
python3 src/main.py
```

## Options CLI (`src/main.py`)

| Option | Description | Default |
|--------|-------------|---------|
| `--watch` | Enables continuous real-time log monitoring | disabled |
| `--file FILE` | Path to the SSH log file | `data/sample_auth.log` |
| `--db DB` | Path to the SQLite database | `data/soc_alerts.db` |
| `--threshold THRESHOLD` | Failed-login threshold before alerting | `5` |

## Configuration Webhook Discord

To receive push alerts in Discord:

1. In your Discord server, go to **Server Settings** → **Integrations** → **Webhooks** → **New Webhook**.
2. Copy the webhook URL (looks like `https://discord.com/api/webhooks/...`).
3. Export it as an environment variable:

```bash
export SOC_WEBHOOK_URL="https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN"
```

Or create a local `.env` file (ignored by Git via `.gitignore`):

```bash
echo 'SOC_WEBHOOK_URL="https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN"' > .env
source .env
```

### Isolated test without modifying Git-tracked files

Use temporary files in `/tmp` to test without touching the repository:

```bash
# 1. Create a test log with 7 failed attempts from one IP (exceeds default threshold of 5)
cat > /tmp/test_auth.log << 'EOF'
Jan 10 04:20:11 server sshd[1301]: Failed password for root from 10.0.0.99 port 51234 ssh2
Jan 10 04:20:35 server sshd[1302]: Failed password for root from 10.0.0.99 port 51235 ssh2
Jan 10 04:21:00 server sshd[1303]: Failed password for root from 10.0.0.99 port 51236 ssh2
Jan 10 04:21:25 server sshd[1304]: Failed password for root from 10.0.0.99 port 51237 ssh2
Jan 10 04:21:50 server sshd[1305]: Failed password for root from 10.0.0.99 port 51238 ssh2
Jan 10 04:22:15 server sshd[1306]: Failed password for root from 10.0.0.99 port 51239 ssh2
Jan 10 04:22:40 server sshd[1307]: Failed password for root from 10.0.0.99 port 51240 ssh2
EOF

# 2. Export Discord webhook URL
export SOC_WEBHOOK_URL="https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN"

# 3. Run with custom log and database paths in /tmp
python3 src/main.py --watch --file /tmp/test_auth.log --db /tmp/test_alerts.db --threshold 5
```

## Real terminal output example (single pass)

```
Nombre de lignes chargees : 8

Tentatives d'echec detectees : 7

Alerte(s) SOC détectée(s) : 1
============================================================

[ALERTE #1]
  Adresse IP      : 185.220.101.34
  Nombre d'echecs : 6
  Utilisateurs cibles : admin, root, test, user
  Première détection  : Jan 10 04:20:11
  Sévérité        : HIGH
------------------------------------------------------------

Incidents sauvegardes dans la base SQLite : 1

Historique recent (1 incident(s)) :
  id=1 | recorded_at=2026-12-10T12:01:04.329533+00:00 | ip=185.220.101.34 | echecs=6 | utilisateurs=admin, root, test, user | first_seen=Jan 10 04:20:11 | last_seen=Jan 10 04:20:11 | severite=HIGH

IPs anonymisees envoyees a l'API IA : ['185.220.XXX.XXX']

Rapport SOC :
RAPPORT SOC HORS-LIGNE
========================
1. Résumé de l'attaque
   - Nombre d'alertes détectées : 1
   - Nombre total de tentatives échouées : 6
   - Adresses IP source (anonymisées) : 185.220.XXX.XXX
   - Utilisateurs ciblés : admin, root, test, user
   - Sévérité maximale : HIGH

2. Technique MITRE ATT&CK
   - T1110 - Brute Force
   - Description : tentatives répétées d'authentification SSH échouées ...

3. Actions de remédiation Linux recommandées
   a) Fail2ban : ...
   b) sshd_config : ...
   c) UFW : ...
```

## Real terminal output example (`--watch` mode)

```
[WATCH] Surveillance de /tmp/test_auth.log (seuil=5, toutes les 2s)
[WATCH] Ctrl+C pour arreter.

[ALERTE TEMPS REEL] IP=10.0.0.99 | echecs=7 | utilisateurs=root | severite=HIGH | sauvegarde SQLite=1 incident(s)
[INFO] SOC_WEBHOOK_URL non definie. Notification webhook ignoree.
```

## License

This project is intended for educational and portfolio purposes in cybersecurity.
