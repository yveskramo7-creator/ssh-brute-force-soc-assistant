# ssh-brute-force-soc-assistant

[English](README.md) | [Français](README.fr.md)

Un assistant SOC léger pour détecter les attaques par force brute SSH, écrit en Python utilisant uniquement la bibliothèque standard (zéro dépendance externe). Conçu comme un projet de portfolio en cybersécurité, il combine un agent d'analyse local avec une génération de rapport IA optionnelle via l'API NVIDIA NIM et des alertes push Discord par webhook.

## Présentation du projet

`ssh-brute-force-soc-assistant` analyse les logs SSH `auth.log` Linux, extrait les tentatives d'authentification échouées, détecte les campagnes de force brute par seuil d'IP dans une fenêtre de temps glissante, stocke les incidents dans SQLite et génère un rapport SOC — soit via l'API NVIDIA NIM, soit entièrement hors-ligne. Des alertes push vers Discord sont envoyées via un webhook natif (zéro dépendance externe).

## Prérequis

- Python 3 (bibliothèque standard uniquement — `urllib`, `sqlite3`, `re`, `json`, `logging`, `argparse`, `pathlib`, `datetime`, `collections`, `os`, `time`)
- Aucun paquet externe (`pip install` n'est pas requis)
- Accès en lecture à un fichier de logs SSH (généralement `/var/log/auth.log` ou `data/sample_auth.log`)
- Accès en écriture au répertoire de la base de données SQLite

## Installation (pas à pas)

```bash
# 1. Cloner ou créer le dossier du projet
git clone https://github.com/your-org/ssh-brute-force-soc-assistant.git
cd ssh-brute-force-soc-assistant

# 2. Copier le fichier d'exemple d'environnement (ne JAMAIS commiter de vrais secrets)
cp .env.example .env
# Éditer .env avec vos propres valeurs (SOC_WEBHOOK_URL, LOG_FILE, DB_PATH, etc.)
# Ne jamais commiter .env contenant de vrais secrets — il est ignoré par Git via .gitignore

# 3. (Optionnel) Créer et activer un environnement virtuel
python3 -m venv venv
source venv/bin/activate

# 4. Lancer l'assistant (passage unique sur l'exemple de log)
python3 src/main.py

# 5. Lancer en mode surveillance temps réel
python3 src/main.py --watch --file /var/log/auth.log --threshold 5 --window 300
```

## Architecture (Mermaid)

```mermaid
flowchart TD
    A[Log SSH auth.log] --> B[parser.py]
    B --> C[detector.py]
    C --> D{Fenêtre glissante\n+ seuil + allowlist}
    D -->|Alerte| E[database.py\nStockage SQLite]
    D -->|Alerte| F[ai_analyst.py\nRapport MITRE ATT&CK T1110]
    D -->|Alerte| G[notifier.py\nWebhook Discord]
    E --> H[Historique des incidents]
    F --> I[Rapport SOC hors-ligne/en ligne]
    G --> J[Canal Discord]
```

## Les 6 modules dans `src/`

| Module | Rôle |
|--------|------|
| `parser.py` | Lit le fichier de logs avec `pathlib` et extrait les tentatives SSH échouées via regex (`timestamp`, `username`, `ip`). Supporte IPv4 et IPv6. Ignore les lignes mal formées. Gère proprement l'absence de fichier. |
| `detector.py` | Regroupe les échecs par adresse IP source, applique un seuil configurable dans une fenêtre de temps glissante, applique l'allowlist, et génère des alertes SOC (`ip`, `attempt_count`, `targeted_users`, `first_seen`, `severity`). |
| `database.py` | Initialise la base SQLite, crée la table `incidents` si nécessaire, enregistre les alertes avec des requêtes paramétrées et relit les incidents récents. |
| `ai_analyst.py` | Anonymise les adresses IPv4/IPv6, nettoie les alertes et génère un rapport SOC structuré (fallback hors-ligne). Tente les modèles NVIDIA NIM (`nemotron-3.5-super-vl-120b-a12b`, `llama-3.3-nemotron-super-49b-v1.5`, `llama-3.1-8b-instruct`, `mistral-7b-instruct-v0.3`). |
| `notifier.py` | Envoie les alertes SOC vers un webhook Discord via `urllib.request`. Charge JSON avec champ `content` tronqué à 1900 caractères. Reprise avec backoff exponentiel, gestion HTTP 429 / `Retry-After`, timeout réseau 10s. L'URL/token du webhook n'apparaît jamais dans les logs. |
| `main.py` | Chaîne le pipeline complet : lecture du log → extraction des échecs → détection de force brute → sauvegarde SQLite → affichage des alertes → génération du rapport IA ou hors-ligne. Prend en charge le mode `--watch` pour une surveillance continue en temps réel. |

## Fonctionnalités clés

- **Détection de force brute par seuil** : une alerte est levée uniquement quand une IP dépasse le nombre configuré d'échecs (défaut : 5).
- **Fenêtre de temps glissante (`--window`)** : seuls les échecs survenus dans les dernières N secondes (défaut : 300 = 5 minutes) sont comptés. Les horodatages expirés sont purgés, permettant une ré-alerte après une nouvelle rafale.
- **Persistance SQLite configurable** : les incidents sont stockés dans une base SQLite configurable avec `recorded_at`, `source_ip`, `attempt_count`, `targeted_users`, `first_seen`, `last_seen` et `severity`.
- **Anonymisation des IP** : les deux derniers octets sont masqués avant toute transmission externe (`185.220.XXX.XXX`, `2001:db8::42`).
- **Allowlist (`--allowlist`)** : exclut des IP (liste séparée par des virgules ou fichier texte) du comptage et de l'alerte.
- **MITRE ATT&CK T1110** : le rapport hors-ligne mappe explicitement l'activité détectée sur la technique T1110 (Brute Force).
- **Mode autonome hors-ligne** : fonctionne sans aucune clé API et génère un rapport SOC structuré complet en local.
- **API NVIDIA NIM optionnelle** : quand `NVIDIA_API_KEY` est exportée, tente de générer un rapport IA via les modèles NVIDIA disponibles.
- **Surveillance en temps réel (`--watch`)** : surveille le fichier de log toutes les 2 secondes, détecte les nouvelles lignes, déclenche une alerte dès qu'une IP dépasse le seuil, sauvegarde dans SQLite et pousse une notification webhook Discord. Détecte la rotation/troncature du fichier.
- **Alertes push Discord natif** : envoi via `urllib.request` avec champ JSON `content`, en-tête `User-Agent: curl/8.0`, troncature à 1900 caractères, reprise avec backoff, gestion HTTP 429 / `Retry-After`.

## Options CLI (`src/main.py`)

| Option | Description | Défaut |
|--------|-------------|---------|
| `--watch` | Active la surveillance en temps réel du fichier de logs | désactivé |
| `--file FILE` | Chemin vers le fichier de logs SSH | `data/sample_auth.log` |
| `--db DB` | Chemin vers la base de données SQLite | `data/soc_alerts.db` |
| `--threshold THRESHOLD` | Seuil de tentatives échouées avant alerte | `5` |
| `--window WINDOW` | Fenêtre de temps glissante en secondes | `300` (5 minutes) |
| `--allowlist ALLOWLIST` | Liste d'IP séparées par des virgules ou chemin vers un fichier texte (une IP par ligne) | désactivée |

## Configuration Webhook Discord

Pour recevoir des alertes push dans Discord :

1. Dans votre serveur Discord, allez dans **Paramètres du serveur** → **Intégrations** → **Webhooks** → **Nouveau webhook**.
2. Copiez l'URL du webhook (ressemble à `https://discord.com/api/webhooks/...`).
3. Exportez-la en tant que variable d'environnement :

```bash
export SOC_WEBHOOK_URL="https://discord.com/api/webhooks/VOTRE_ID/VOTRE_JETON"
```

Ou créez un fichier `.env` local (ignorée par Git via `.gitignore`) :

```bash
cp .env.example .env
# Éditer .env et définir SOC_WEBHOOK_URL
source .env
```

## Test isolé dans /tmp (sans modifier les fichiers suivis par Git)

Utilisez des fichiers temporaires dans `/tmp` pour tester sans toucher au dépôt :

```bash
# 1. Créer un fichier de test avec 7 tentatives échouées depuis une même IP (dépasse le seuil par défaut de 5)
cat > /tmp/test_auth.log << 'EOF'
Jan 10 04:20:11 server sshd[1301]: Failed password for root from 198.51.100.34 port 51234 ssh2
Jan 10 04:20:35 server sshd[1302]: Failed password for root from 198.51.100.34 port 51235 ssh2
Jan 10 04:21:00 server sshd[1303]: Failed password for root from 198.51.100.34 port 51236 ssh2
Jan 10 04:21:25 server sshd[1304]: Failed password for root from 198.51.100.34 port 51237 ssh2
Jan 10 04:21:50 server sshd[1305]: Failed password for root from 198.51.100.34 port 51238 ssh2
Jan 10 04:22:15 server sshd[1306]: Failed password for root from 198.51.100.34 port 51239 ssh2
Jan 10 04:22:40 server sshd[1307]: Failed password for root from 198.51.100.34 port 51240 ssh2
EOF

# 2. Lancer avec des chemins de log et de base de données personnalisés dans /tmp
python3 src/main.py --watch --file /tmp/test_auth.log --db /tmp/test_alerts.db --threshold 5 --window 300
```

Test avec allowlist (IP exclue de l'alerte) :

```bash
python3 src/main.py --file /tmp/test_auth.log --db /tmp/test_alerts.db --threshold 5 --allowlist "198.51.100.34"
```

## Exemple de sortie (IP anonymisées)

Passage unique :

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

Mode surveillance :

```
2026-12-18T14:20:00Z INFO [ssh-soc-assistant] Surveillance de /tmp/test_auth.log (seuil=5, fenêtre=300s, toutes les 2s)
2026-12-18T14:20:00Z WARNING [ssh-soc-assistant] ALERTE TEMPS REEL ip=198.51.100.34 echecs=6 utilisateurs=root severite=HIGH sauvegarde_sqlite=1
2026-12-18T14:20:00Z INFO [ssh-soc-assistant] SOC_WEBHOOK_URL non definie. Notification webhook ignoree.
```

## Tests automatisés

Lancez la suite complète de tests (unitaires + intégration, 46 tests) :

```bash
python3 -m unittest discover -s tests -v
```

La suite couvre :
- **`tests/test_parser.py`** : parsing IPv4/IPv6, lignes mal formées/vides/corrompues, détection insensible à la casse
- **`tests/test_detector.py`** : logique de seuil, fenêtre glissante (dans/hors fenêtre), allowlist (liste CSV et fichier), niveaux de sévérité, utilisateurs cibles uniques
- **`tests/test_notifier.py`** : succès webhook Discord (HTTP 204), troncature des longs messages à 1900 caractères, reprises en cas d'erreur réseau (URLError/TimeoutError), rate limit HTTP 429 avec `Retry-After`, HTTP 403 sans reprise, URL/token du webhook jamais exposés dans les logs
- **`tests/test_database.py`** : création de table SQLite, insertion d'alertes, lecture des alertes récentes, base de données manquante
- **`tests/test_integration.py`** : pipeline de bout en bout, allowlist depuis un fichier texte, détection de rotation/troncature de fichier, intégration du mode watch

## Déploiement Linux (`deploy/`)

Le dossier `deploy/` contient les artefacts de déploiement en production :

| Fichier | But |
|---------|-----|
| `deploy/ssh-soc-assistant.service` | Unité systemd : s'exécute en tant qu'utilisateur non privilégié `soc-assistant`, groupe `adm` (pour lire `/var/log/auth.log`), `EnvironmentFile=/etc/ssh-soc-assistant/env`, `Restart=on-failure`, `RestartSec=5`, durcissement (`NoNewPrivileges=true`, `ProtectSystem=full`, etc.) |
| `deploy/backup_db.sh` | Sauvegarde à chaud de la base SQLite via `sqlite3.Connection.backup` (sans corruption), horodatage UTC, conserve les 7 dernières sauvegardes |
| `deploy/install.sh` | Script d'installation : copie du projet vers `/opt/ssh-brute-force-soc-assistant`, création de `/var/lib/ssh-soc-assistant` et `/etc/ssh-soc-assistant` (chmod 750), installation du `.env` (chmod 600), création de l'utilisateur système `soc-assistant`, installation du service systemd. Supporte `--dry-run`. |

Le script de sauvegarde utilise `sqlite3.Connection.backup` de Python pour une copie sûre et non bloquante de la base de données en cours d'utilisation. Les permissions de fichiers locaux ne sont pas modifiées par l'exécution de l'assistant lui-même.

## Limitations connues

- **Outil mono-serveur** : conçu pour surveiller un seul `auth.log` d'hôte ; n'est pas un SIEM distribué.
- **Pas de blocage d'IP automatique** : les actions Fail2ban/sshd_config/UFW sont recommandées dans le rapport mais ne sont pas appliquées automatiquement, afin d'éviter de couper un accès légitime par erreur.
- **Dépendance au format sshd** : le parsing repose sur le format syslog standard `Failed password ... from <ip> port ... ssh2` ; une configuration sshd non standard peut ne pas être parseée.
- **Rapport hors-ligne par défaut** : sans `NVIDIA_API_KEY`, le rapport structuré hors-ligne est généré au lieu d'un rapport généré par IA.

## Rappel de sécurité

**Ne jamais publier** :
- De vrais journaux système (`/var/log/auth.log` ou similaire)
- De vraies adresses IP personnelles ou internes
- Une vraie base de données SQLite (`soc_alerts.db`)
- Une vraie URL ou un vrai token de webhook Discord

Utilisez le modèle `.env.example` et les fichiers de test dans `/tmp/` pour les démonstrations.

## Licence

Ce projet est sous licence MIT. Voir [LICENSE](LICENSE) pour les détails.

Copyright (c) 2026 Yves Kramo.
