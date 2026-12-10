# ssh-brute-force-soc-assistant

[English](README.md) | [Français](README.fr.md)

A lightweight Security Operations Center (SOC) assistant for detecting SSH brute-force attacks, written in Python. Designed as a cybersecurity portfolio project, it combines a local analysis agent with optional AI-powered reporting via the NVIDIA NIM API.

## Project overview

`ssh-brute-force-soc-assistant` parses Linux `auth.log` SSH logs, extracts failed authentication attempts, detects brute-force campaigns by IP threshold, stores incidents in SQLite, and generates a SOC report — either through the NVIDIA NIM API or fully offline.

The architecture is **hybrid**:

- **Local agent** (`src/` modules): log parsing, regex extraction, threshold detection, SQLite persistence, IP anonymization, and offline report generation.
- **AI analysis layer** (optional): NVIDIA NIM API (`meta/llama-3.3-nemotron-super-49b-v1.5`, etc.) for natural-language SOC reporting when `NVIDIA_API_KEY` is available.

## Architecture

```
ssh-brute-force-soc-assistant/
├── .gitignore
├── README.md
├── README.fr.md
├── data/
│   └── sample_auth.log
└── src/
    ├── main.py          # Entry point: orchestrates the 5-step pipeline
    ├── parser.py        # Log reading + regex extraction of failed logins
    ├── detector.py      # Brute-force detection by threshold + alert display
    ├── database.py      # SQLite initialization, save + read incidents
    └── ai_analyst.py    # IP anonymization, offline report, NVIDIA API client
```

## The 5 modules in `src/`

| Module | Role |
|--------|------|
| `parser.py` | Reads the log file with `pathlib` and extracts failed SSH login attempts via regex (`timestamp`, `username`, `ip`). Handles missing files gracefully. |
| `detector.py` | Groups failed logins by source IP, applies a configurable threshold (default: 5), and generates SOC alerts (`ip`, `attempt_count`, `targeted_users`, `first_seen`, `severity`). Displays alerts in the terminal. |
| `database.py` | Initializes a SQLite database (`data/soc_alerts.db`), creates the `incidents` table if missing, saves alerts with parameterized queries, and retrieves recent incidents. |
| `ai_analyst.py` | Anonymizes IPv4 addresses (masks last two octets, e.g. `185.220.101.34` → `185.220.XXX.XXX`), sanitizes alerts, and generates a SOC report. Tries NVIDIA NIM models (`nemotron-3.5-super-vl-120b-a12b`, `llama-3.3-nemotron-super-49b-v1.5`, `llama-3.1-8b-instruct`, `mistral-7b-instruct-v0.3`) sequentially. Falls back to a structured **offline report** if no API key is set or all models return HTTP errors. |
| `main.py` | Chains the full pipeline: read log → extract failures → detect brute force → save to SQLite → display alerts → generate AI/offline report. |

## Key features

- **Brute-force detection by threshold**: alerts are raised only when an IP exceeds the configurable failure count (default: 5).
- **SQLite persistence**: incidents stored in `data/soc_alerts.db` with `recorded_at`, `source_ip`, `attempt_count`, `targeted_users`, `first_seen`, `last_seen`, and `severity`.
- **IP anonymization**: last two octets masked before any external transmission (`185.220.XXX.XXX`).
- **MITRE ATT&CK T1110**: offline report explicitly maps detected activity to technique T1110 (Brute Force).
- **Autonomous offline mode**: works without any API key; generates a complete structured SOC report locally.
- **Optional NVIDIA NIM API**: when `NVIDIA_API_KEY` is exported, attempts to generate an AI-powered report using available NVIDIA models.

## Installation (Ubuntu)

```bash
# 1. Clone or create the project folder
mkdir -p ssh-brute-force-soc-assistant && cd ssh-brute-force-soc-assistant

# 2. Create the directory structure
mkdir -p data src

# 3. Copy the source files: parser.py, detector.py, database.py, ai_analyst.py, main.py
#    and data/sample_auth.log into the project.

# 4. (Optional) Create a virtual environment
python3 -m venv venv
source venv/bin/activate

# 5. Run the assistant
python3 src/main.py
```

### Optional: enable NVIDIA NIM API reporting

```bash
export NVIDIA_API_KEY="your_nvidia_api_key"
python3 src/main.py
```

## Real terminal output example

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

Rapport SOC genere par l'assistant IA :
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

## License

This project is intended for educational and portfolio purposes in cybersecurity.
