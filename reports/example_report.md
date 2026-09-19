# Cadre d'évaluation de la sécurité des réseaux 5G — rapport

**Campagne laboratoire** (RFC1918 uniquement) — sorties d'outils déposées, non relancées par cet outil.

Score de vulnérabilité : somme (poids × 1 si OUI) / somme des poids applicables.
Les **N.A.** (test non réalisable ou fichier absent) sont exclus du dénominateur.

## Tableau 3.4 — attaque × cœur

| Attaque | open5gs | free5gc | openairinterface |
| --- | --- | --- | --- |
| Attaque par dictionnaire | N.A. | N.A. | N.A. |
| Force brute | N.A. | N.A. | N.A. |
| Injection SQL | N.A. | N.A. | NON |
| Injection NoSQL | OUI | NON | N.A. |
| Robustesse JWT | N.A. | NON | N.A. |
| Traversée de répertoire | NON | NON | OUI |
| Détournement de clics (clickjacking) | OUI | OUI | N.A. |
| DoS / DDoS | NON | NON | NON |
| Fuite d'autorisations BDD | OUI | NON | OUI |

## Scores par cœur

| Cœur | Score (0–1) | Score (%) | Tests applicables | N.A. | Catégories OUI |
| --- | --- | --- | --- | --- | --- |
| open5gs | 0.6364 | 63.6 | 5 | 4 | nosqli, clickjacking, db_permissions |
| free5gc | 0.0769 | 7.7 | 6 | 3 | clickjacking |
| openairinterface | 0.5000 | 50.0 | 4 | 5 | dirtraversal, db_permissions |

Plus le score est **élevé**, plus le cœur est vulnérable *sur les tests applicables*.
Classement (du moins vulnérable au plus vulnérable) : **free5gc < openairinterface < open5gs**.

## Faiblesses détectées (OUI) et preuves

### open5gs — Injection NoSQL

- Fichier : `nosql_result.txt`
- Outil (déclaré) : pymongo
- Notes : Authentification Mongo absente (exemple fidèle au mémoire)

```
connexion 192.168.10.8:27017 sans identifiants : list_database_names() OK
```

### open5gs — Détournement de clics (clickjacking)

- Fichier : `clickjacking_result.txt`
- Outil (déclaré) : nikto
- Notes : X-Frame-Options absent (aligné nikto.txt)

```
The anti-clickjacking X-Frame-Options header is not present.
```

### open5gs — Fuite d'autorisations BDD

- Fichier : `db_permissions_raw.txt`
- Outil (déclaré) : —
- Notes : Mongo sans authentification

```
list_database_names sans credentials
```

### free5gc — Détournement de clics (clickjacking)

- Fichier : `clickjacking_result.txt`
- Outil (déclaré) : nikto
- Notes : X-Frame-Options absent

```
header missing
```

### openairinterface — Traversée de répertoire

- Fichier : `dirtraversal_result.txt`
- Outil (déclaré) : —
- Notes : Preuve de concept lecture (données factices, mémoire § OAI)

```
GET .../..../..../etc/passwd → root:x:0:0: (extrait tronqué)
```

### openairinterface — Fuite d'autorisations BDD

- Fichier : `db_permissions_raw.txt`
- Outil (déclaré) : —
- Notes : Compte MySQL trop privilégié (exemple SHOW GRANTS)

```
GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' (extrait d'exemple)
```


## Contre-mesures recommandées

### Attaque par dictionnaire

Aucun OUI sur cette campagne (rappel préventif).
- Interdire les mots de passe par défaut sur les interfaces d'administration.
- Imposer une politique de mot de passe et un verrouillage après échecs.
- Restreindre l'accès WebUI au réseau de gestion (pas d'exposition depuis le RAN simulé).

### Force brute

Aucun OUI sur cette campagne (rappel préventif).
- Limiter le débit d'authentification et journaliser les échecs.
- Préférer un SSO / certificats mutuels pour les consoles d'exploitation.

### Injection SQL

Aucun OUI sur cette campagne (rappel préventif).
- Utiliser exclusivement des requêtes paramétrées (aucun concaténage SQL).
- Accorder au compte applicatif le moindre privilège (pas de SUPER/FILE).

### Injection NoSQL

Cœurs concernés : open5gs
- Activer l'authentification MongoDB (SCRAM) et désactiver l'accès anonyme.
- Valider et typer les entrées JSON ; ne jamais interpoler d'opérateurs ($gt, $where).
- Écouter Mongo uniquement sur localhost ou le réseau de gestion RFC1918.

### Robustesse JWT

Aucun OUI sur cette campagne (rappel préventif).
- Utiliser une clé secrète longue, aléatoire, hors dépôt ; ou passer en RS256.
- Restreindre alg à la valeur attendue (rejeter alg=none).
- Réduire la durée de vie des jetons et prévoir une révocation.

### Traversée de répertoire

Cœurs concernés : openairinterface
- Résoudre le chemin (realpath) et vérifier qu'il reste dans la racine autorisée.
- Servir les fichiers statiques via le serveur web, pas via un paramètre utilisateur.

### Détournement de clics (clickjacking)

Cœurs concernés : open5gs, free5gc
- Ajouter X-Frame-Options: DENY (ou SAMEORIGIN si un frame interne est requis).
- Ajouter Content-Security-Policy: frame-ancestors 'none'.

### DoS / DDoS

Aucun OUI sur cette campagne (rappel préventif).
- Limiter le nombre de connexions concurrentes et le débit par source.
- Placer un reverse proxy avec timeouts (ex. nginx) devant les WebUI.
- Isoler le plan de gestion du plan utilisateur 5G.

### Fuite d'autorisations BDD

Cœurs concernés : open5gs, openairinterface
- Authentifier toute base (Mongo / MySQL) ; pas de root sans mot de passe.
- SHOW GRANTS / roles : retirer FILE, SUPER, dbAdminAnyDatabase s'ils ne sont pas nécessaires.
- Sauvegarder et journaliser les accès d'administration.


## Recon / webscan (fichiers déposés)

### open5gs

- Nmap ports ouverts : 22/tcp ssh (OpenSSH 8.9p1 Ubuntu 3ubuntu0.4 (Ubuntu Linux; protocol 2.0)), 9090/tcp http (Go-http-client/1.1), 9999/tcp abyss (nginx 1.18.0 (Ubuntu))
- WhatWeb : http://192.168.10.8:9999 title=Open5GS ; http://192.168.10.8:9090 ; http://192.168.10.8:3000 title=Open5GS x_powered_by=Express
- Dirb chemins : 2 chemins, 1 répertoires
- Nikto en-têtes manquants : X-Frame-Options, X-Content-Type-Options

### free5gc

- Nmap ports ouverts : n/a (nmap.txt absent)
- WhatWeb : n/a
- Dirb chemins : 0 chemins, 0 répertoires
- Nikto en-têtes manquants : aucun (ou nikto.txt absent)

### openairinterface

- Nmap ports ouverts : n/a (nmap.txt absent)
- WhatWeb : n/a
- Dirb chemins : 0 chemins, 0 répertoires
- Nikto en-têtes manquants : aucun (ou nikto.txt absent)


---

*Outil 5g-secaudit — V1 reporting. WhatWeb : lancer avec `--color=never` pour ne pas casser le parseur.*