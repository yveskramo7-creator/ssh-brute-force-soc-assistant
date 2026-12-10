# ssh-brute-force-soc-assistant

[English](README.md) | [Français](README.fr.md)

Un assistant SOC léger pour détecter les attaques par force brute SSH, écrit en Python. Conçu comme un projet de portfolio en cybersécurité, il combine un agent d'analyse local avec une génération de rapport IA optionnelle via l'API NVIDIA NIM et des alertes push Discord par webhook.

## Présentation du projet

`ssh-brute-force-soc-assistant` analyse les logs SSH `auth.log` Linux, extrait les tentatives d'authentification échouées, détecte les campagnes de force brute par seuil d'IP, stocke les incidents dans SQLite et génère un rapport SOC — soit via l'API NVIDIA NIM, soit entièrement hors-ligne. La version 2 ajoute la surveillance continue en temps réel (`--watch`), la persistance SQLite configurable, et des alertes push vers Discord via un webhook natif (zéro dépendance externe).

L'architecture est **hybride** :

- **Agent local** (modules `src/`) : lecture des logs, extraction par regex, détection par seuil, persistance SQLite, anonymisation des IP, génération de rapport hors-ligne et notification webhook Discord.
- **Couche d'analyse IA** (optionnelle) : API NVIDIA NIM (`nemotron-3.5-super-vl-120b-a12b`, etc.) pour un rapport SOC en langage naturel lorsque `NVIDIA_API_KEY` est disponible.

## Architecture

```
ssh-brute-force-soc-assistant/
├── .gitignore
├── README.md
├── README.fr.md
├── data/
│   └── sample_auth.log
└── src/
    ├── main.py          # Point d'entrée : orchestre le pipeline (mode normal ou --watch)
    ├── parser.py        # Lecture des logs + extraction regex des échecs de connexion
    ├── detector.py      # Détection de force brute par seuil + affichage des alertes
    ├── database.py      # Initialisation SQLite, sauvegarde + lecture des incidents
    ├── ai_analyst.py    # Anonymisation IP, rapport hors-ligne, client API NVIDIA
    └── notifier.py      # Notification webhook Discord (JSON content, troncature à 1900 caractères, gestion des erreurs HTTP)
```

## Rôle des 6 modules dans `src/`

| Module | Rôle |
|--------|------|
| `parser.py` | Lit le fichier de logs avec `pathlib` et extrait les tentatives SSH échouées via regex (`timestamp`, `username`, `ip`). Gère proprement l'absence de fichier. |
| `detector.py` | Regroupe les échecs par adresse IP source, applique un seuil configurable (défaut : 5) et génère des alertes SOC (`ip`, `attempt_count`, `targeted_users`, `first_seen`, `severity`). Affiche les alertes dans le terminal. |
| `database.py` | Initialise la base SQLite (`data/soc_alerts.db`), crée la table `incidents` si nécessaire, enregistre les alertes avec des requêtes paramétrées et relit les incidents récents. |
| `ai_analyst.py` | Anonymise les adresses IPv4 (masque les deux derniers octets, ex. `185.220.101.34` → `185.220.XXX.XXX`), nettoie les alertes et génère un rapport SOC. Tente les modèles NVIDIA NIM (`nemotron-3.5-super-vl-120b-a12b`, `llama-3.3-nemotron-super-49b-v1.5`, `llama-3.1-8b-instruct`, `mistral-7b-instruct-v0.3`) séquentiellement. Bascule sur un **rapport hors-ligne structuré** si aucune clé API n'est définie ou si tous les modèles retournent une erreur HTTP. |
| `notifier.py` | Envoie les alertes SOC vers un webhook Discord via `urllib.request` (zéro dépendance externe). Construit une charge JSON avec un champ `content` tronqué à 1900 caractères pour respecter la limite de 2000 caractères de Discord. Gère proprement l'absence de `SOC_WEBHOOK_URL` et les erreurs HTTP. |
| `main.py` | Chaîne le pipeline complet : lecture du log → extraction des échecs → détection de force brute → sauvegarde SQLite → affichage des alertes → génération du rapport IA ou hors-ligne. Prend en charge le mode `--watch` pour une surveillance continue en temps réel. |

## Fonctionnalités clés

- **Détection de force brute par seuil** : une alerte est levée uniquement quand une IP dépasse le nombre configuré d'échecs (défaut : 5).
- **Persistance SQLite configurable** : les incidents sont stockés dans une base SQLite configurable avec `recorded_at`, `source_ip`, `attempt_count`, `targeted_users`, `first_seen`, `last_seen` et `severity`.
- **Anonymisation des IP** : les deux derniers octets sont masqués avant toute transmission externe (`185.220.XXX.XXX`).
- **MITRE ATT&CK T1110** : le rapport hors-ligne mappe explicitement l'activité détectée sur la technique T1110 (Brute Force).
- **Mode autonome hors-ligne** : fonctionne sans aucune clé API et génère un rapport SOC structuré complet en local.
- **API NVIDIA NIM optionnelle** : quand `NVIDIA_API_KEY` est exportée, tente de générer un rapport IA via les modèles NVIDIA disponibles.
- **Surveillance en temps réel (`--watch`)** : surveille le fichier de log toutes les 2 secondes, détecte les nouvelles lignes, déclenche une alerte dès qu'une IP dépasse le seuil, sauvegarde dans SQLite et pousse une notification webhook Discord.
- **Alertes push Discord natif** : envoi via `urllib.request` avec champ JSON `content`, en-tête `User-Agent: curl/8.0`, troncature à 1900 caractères et rapport détaillé des erreurs HTTP.

## Nouveautés de la v2

- **Surveillance continue en temps réel** (`--watch`) : surveille le fichier de log toutes les 2 secondes, détecte les lignes nouvellement ajoutées et déclenche une alerte dès qu'une IP franchit le seuil.
- **Déduplication par IP** : une seule notification est émise par adresse IP, même si le seuil reste dépassé lors des sondages suivants.
- **Persistance SQLite configurable** : le chemin de la base de données est configurable via l'option `--db` (défaut : `data/soc_alerts.db`).
- **Rapport d'incident SOC** : chaque alerte génère un rapport SOC structuré incluant un résumé de l'attaque, la technique MITRE ATT&CK T1110 et trois actions de remédiation Linux (Fail2ban, `sshd_config`, UFW).
- **Push Discord natif** : les alertes sont envoyées à Discord via `urllib.request` sans dépendance externe.

## Installation sous Ubuntu

```bash
# 1. Créer le dossier du projet
mkdir -p ssh-brute-force-soc-assistant && cd ssh-brute-force-soc-assistant

# 2. Créer l'arborescence
mkdir -p data src

# 3. Copier les fichiers sources : parser.py, detector.py, database.py, ai_analyst.py,
#    notifier.py, main.py ainsi que data/sample_auth.log dans le projet.

# 4. (Optionnel) Créer un environnement virtuel
python3 -m venv venv
source venv/bin/activate

# 5. Lancer l'assistant (passage unique)
python3 src/main.py
```

## Options CLI (`src/main.py`)

| Option | Description | Défaut |
|--------|-------------|---------|
| `--watch` | Active la surveillance en temps réel du fichier de logs | désactivé |
| `--file FILE` | Chemin vers le fichier de logs SSH | `data/sample_auth.log` |
| `--db DB` | Chemin vers la base de données SQLite | `data/soc_alerts.db` |
| `--threshold THRESHOLD` | Seuil de tentatives échouées avant alerte | `5` |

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
echo 'SOC_WEBHOOK_URL="https://discord.com/api/webhooks/VOTRE_ID/VOTRE_JETON"' > .env
source .env
```

### Test isolé sans modifier les fichiers suivis par Git

Utilisez des fichiers temporaires dans `/tmp` pour tester sans toucher au dépôt :

```bash
# 1. Créer un fichier de test avec 7 tentatives échouées depuis une même IP (dépasse le seuil par défaut de 5)
cat > /tmp/test_auth.log << 'EOF'
Jan 10 04:20:11 server sshd[1301]: Failed password for root from 10.0.0.99 port 51234 ssh2
Jan 10 04:20:35 server sshd[1302]: Failed password for root from 10.0.0.99 port 51235 ssh2
Jan 10 04:21:00 server sshd[1303]: Failed password for root from 10.0.0.99 port 51236 ssh2
Jan 10 04:21:25 server sshd[1304]: Failed password for root from 10.0.0.99 port 51237 ssh2
Jan 10 04:21:50 server sshd[1305]: Failed password for root from 10.0.0.99 port 51238 ssh2
Jan 10 04:22:15 server sshd[1306]: Failed password for root from 10.0.0.99 port 51239 ssh2
Jan 10 04:22:40 server sshd[1307]: Failed password for root from 10.0.0.99 port 51240 ssh2
EOF

# 2. Exporter l'URL du webhook Discord
export SOC_WEBHOOK_URL="https://discord.com/api/webhooks/VOTRE_ID/VOTRE_JETON"

# 3. Lancer avec des chemins de log et de base de données personnalisés dans /tmp
python3 src/main.py --watch --file /tmp/test_auth.log --db /tmp/test_alerts.db --threshold 5
```

## Exemple réel de sortie terminal (passage unique)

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

## Exemple réel de sortie terminal (mode `--watch`)

```
[WATCH] Surveillance de /tmp/test_auth.log (seuil=5, toutes les 2s)
[WATCH] Ctrl+C pour arreter.

[ALERTE TEMPS REEL] IP=10.0.0.99 | echecs=7 | utilisateurs=root | severite=HIGH | sauvegarde SQLite=1 incident(s)
[INFO] SOC_WEBHOOK_URL non definie. Notification webhook ignoree.
```

## Licence

Ce projet est destiné à des fins pédagogiques et de portfolio en cybersécurité.
