# ssh-brute-force-soc-assistant

[English](README.md) | [Français](README.fr.md)

Un assistant SOC léger pour détecter les attaques par force brute SSH, écrit en Python. Conçu comme un projet de portfolio en cybersécurité, il combine un agent d'analyse local avec une génération de rapport IA optionnelle via l'API NVIDIA NIM.

## Présentation du projet

`ssh-brute-force-soc-assistant` analyse les logs SSH `auth.log` Linux, extrait les tentatives d'authentification échouées, détecte les campagnes de force brute par seuil d'IP, stocke les incidents dans SQLite et génère un rapport SOC — soit via l'API NVIDIA NIM, soit entièrement hors-ligne.

L'architecture est **hybride** :

- **Agent local** (modules `src/`) : lecture des logs, extraction par regex, détection par seuil, persistance SQLite, anonymisation des IP et génération de rapport hors-ligne.
- **Couche d'analyse IA** (optionnelle) : API NVIDIA NIM (`meta/llama-3.3-nemotron-super-49b-v1.5`, etc.) pour un rapport SOC en langage naturel lorsque `NVIDIA_API_KEY` est disponible.

## Architecture

```
ssh-brute-force-soc-assistant/
├── .gitignore
├── README.md
├── README.fr.md
├── data/
│   └── sample_auth.log
└── src/
    ├── main.py          # Point d'entrée : orchestre le pipeline en 5 étapes
    ├── parser.py        # Lecture des logs + extraction regex des échecs de connexion
    ├── detector.py      # Détection de force brute par seuil + affichage des alertes
    ├── database.py      # Initialisation SQLite, sauvegarde + lecture des incidents
    └── ai_analyst.py    # Anonymisation IP, rapport hors-ligne, client API NVIDIA
```

## Rôle des 5 modules dans `src/`

| Module | Rôle |
|--------|------|
| `parser.py` | Lit le fichier de logs avec `pathlib` et extrait les tentatives SSH échouées via regex (`timestamp`, `username`, `ip`). Gère proprement l'absence de fichier. |
| `detector.py` | Regroupe les échecs par adresse IP source, applique un seuil configurables (défaut : 5) et génère des alertes SOC (`ip`, `attempt_count`, `targeted_users`, `first_seen`, `severity`). Affiche les alertes dans le terminal. |
| `database.py` | Initialise la base SQLite (`data/soc_alerts.db`), crée la table `incidents` si nécessaire, enregistre les alertes avec des requêtes paramétrées et relit les incidents récents. |
| `ai_analyst.py` | Anonymise les adresses IPv4 (masque les deux derniers octets, ex. `185.220.101.34` → `185.220.XXX.XXX`), nettoie les alertes et génère un rapport SOC. Tente les modèles NVIDIA NIM (`nemotron-3.5-super-vl-120b-a12b`, `llama-3.3-nemotron-super-49b-v1.5`, `llama-3.1-8b-instruct`, `mistral-7b-instruct-v0.3`) séquentiellement. Bascule sur un **rapport hors-ligne structuré** si aucune clé API n'est définie ou si tous les modèles retournent une erreur HTTP. |
| `main.py` | Chaîne le pipeline complet : lecture du log → extraction des échecs → détection de force brute → sauvegarde SQLite → affichage des alertes → génération du rapport IA ou hors-ligne. |

## Fonctionnalités clés

- **Détection de force brute par seuil** : une alerte est levée uniquement quand une IP dépasse le nombre configuré d'échecs (défaut : 5).
- **Persistance SQLite** : les incidents sont stockés dans `data/soc_alerts.db` avec `recorded_at`, `source_ip`, `attempt_count`, `targeted_users`, `first_seen`, `last_seen` et `severity`.
- **Anonymisation des IP** : les deux derniers octets sont masqués avant toute transmission externe (`185.220.XXX.XXX`).
- **MITRE ATT&CK T1110** : le rapport hors-ligne mappe explicitement l'activité détectée sur la technique T1110 (Brute Force).
- **Mode autonome hors-ligne** : fonctionne sans aucune clé API et génère un rapport SOC structuré complet en local.
- **API NVIDIA NIM optionnelle** : quand `NVIDIA_API_KEY` est exportée, tente de générer un rapport IA via les modèles NVIDIA disponibles.

## Installation sous Ubuntu

```bash
# 1. Créer le dossier du projet
mkdir -p ssh-brute-force-soc-assistant && cd ssh-brute-force-soc-assistant

# 2. Créer l'arborescence
mkdir -p data src

# 3. Copier les fichiers sources : parser.py, detector.py, database.py, ai_analyst.py, main.py
#    ainsi que data/sample_auth.log dans le projet.

# 4. (Optionnel) Créer un environnement virtuel
python3 -m venv venv
source venv/bin/activate

# 5. Lancer l'assistant
python3 src/main.py
```

### Optionnel : activer le rapport via l'API NVIDIA NIM

```bash
export NVIDIA_API_KEY="votre_cle_api_nvidia"
python3 src/main.py
```

## Exemple réel de sortie terminal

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
   - Description : tentatives répétées d'authentification SSH échouées visant à deviner des mots de passe ou à énumérer des comptes.

3. Actions de remédiation Linux recommandées
   a) Fail2ban : ...
   b) sshd_config : ...
   c) UFW : ...
```

## Licence

Ce projet est destiné à des fins pédagogiques et de portfolio en cybersécurité.
