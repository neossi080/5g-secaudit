# 5g-secaudit

Cadre d'évaluation de la sécurité des **cœurs 5G de laboratoire** (mémoire ENSPY/UY1, cas Cameroun).
Cette V1 **n'exécute pas** Nmap, Nikto, Hydra, sqlmap, Slowloris ni jwt_tool : elle agrège les sorties
que vous déposez, calcule un score, et génère un rapport au format du **tableau 3.4**.
Les seules requêtes réseau optionnelles sont un **GET d'en-têtes HTTP** et un **audit BDD en lecture**.

Périmètre : machines virtuelles que vous contrôlez, adresses **RFC1918** uniquement.

## Installation (Kali ou Windows)

Python 3.11+ :

```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows : .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest tests/ -q
```

Copier `config/.env.example` vers `config/.env` (jamais commit).

## Dépôt des sorties Kali

```
raw_outputs/<cœur>/nmap.txt
raw_outputs/<cœur>/whatweb.txt
raw_outputs/<cœur>/dirb.txt
raw_outputs/<cœur>/nikto.txt
raw_outputs/<cœur>/*_result.txt
```

**WhatWeb :** toujours lancer avec `--color=never`. Les codes ANSI cassent `parse_whatweb`.

```bash
whatweb --color=never http://192.168.10.8:3000 > raw_outputs/open5gs/whatweb.txt
```

Fichiers `*_result.txt` — première métadonnée obligatoire :

```text
RESULT: OUI
CATEGORY: nosqli
TOOL: pymongo
NOTES: ...

---
preuve tronquée
```

`RESULT` ∈ `OUI` | `NON` | `N.A.`. Fichier absent = **N.A.** dans le tableau.

| Fichier | Catégorie |
|---------|-----------|
| `dictionary_result.txt` | dictionnaire |
| `hydra_result.txt` / `bruteforce_result.txt` | force brute |
| `sqlmap_result.txt` | injection SQL |
| `nosql_result.txt` | injection NoSQL |
| `jwt_result.txt` | JWT |
| `dirtraversal_result.txt` | traversée de répertoire |
| `clickjacking_result.txt` | clickjacking |
| `dos_result.txt` | DoS/DDoS |
| `db_permissions_raw.txt` | fuite d'autorisations BDD |

## CLI

```bash
python cli.py report --raw-outputs raw_outputs --output reports/
python cli.py run --core open5gs --profile safe --output reports/
python cli.py check-target 192.168.10.8
```

`profile=full` reste du parse seul pour l'instant (les checks live ont leurs commandes dédiées).

```bash
# GET d'en-têtes (RFC1918 uniquement, pas de flag d'autorisation)
python cli.py headers --url http://192.168.10.8:3000 \
  --write raw_outputs/open5gs/clickjacking_result.txt

# Audit BDD lecture seule (Mongo sans auth, ou SHOW GRANTS MySQL)
python cli.py db-audit --core open5gs --write raw_outputs/open5gs
```

## Score de vulnérabilité (méthode pour le jury)

Le mémoire concluait qualitativement (« Free5GC semble meilleur ») sans note.
Formule transparente, poids dans `scoring/weights.yaml` (modifiables) :

```
score(cœur) = Σ (poids_catégorie × 1 si OUI, 0 si NON) / Σ poids des catégories applicables
```

- **OUI** = faiblesse constatée (contribue au numérateur).
- **NON** = test fait, pas de faiblesse (dans le dénominateur, 0 au numérateur).
- **N.A.** = non réalisable ou fichier manquant → **exclu** (un cœur sans WebUI n'est pas pénalisé sur Hydra).

Poids par défaut : fuite BDD et injections = 3 ; DoS, brute/dictionnaire, JWT, traversée = 2 ; clickjacking (en-tête) = 1.

Un score **plus élevé** = plus vulnérable *sur les tests faits*. Le classement de l'exemple factice
(`tests/fixtures/campaign/`) illustre l'intuition du mémoire : Free5GC < OAI < Open5GS.

## Rapports

`reports/report.md`, `report.html`, `campaign.json`. Un exemple figé :
`reports/example_report.md` (données **factices**, pas une campagne réelle).
