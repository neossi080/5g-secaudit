"""Contre-mesures défensives par catégorie (logique des § 3.1.3 / 3.2.3 / 3.3.3)."""

from __future__ import annotations

COUNTERMEASURES: dict[str, list[str]] = {
    "dictionary": [
        "Interdire les mots de passe par défaut sur les interfaces d'administration.",
        "Imposer une politique de mot de passe et un verrouillage après échecs.",
        "Restreindre l'accès WebUI au réseau de gestion (pas d'exposition depuis le RAN simulé).",
    ],
    "bruteforce": [
        "Limiter le débit d'authentification et journaliser les échecs.",
        "Préférer un SSO / certificats mutuels pour les consoles d'exploitation.",
    ],
    "sqli": [
        "Utiliser exclusivement des requêtes paramétrées (aucun concaténage SQL).",
        "Accorder au compte applicatif le moindre privilège (pas de SUPER/FILE).",
    ],
    "nosqli": [
        "Activer l'authentification MongoDB (SCRAM) et désactiver l'accès anonyme.",
        "Valider et typer les entrées JSON ; ne jamais interpoler d'opérateurs ($gt, $where).",
        "Écouter Mongo uniquement sur localhost ou le réseau de gestion RFC1918.",
    ],
    "jwt": [
        "Utiliser une clé secrète longue, aléatoire, hors dépôt ; ou passer en RS256.",
        "Restreindre alg à la valeur attendue (rejeter alg=none).",
        "Réduire la durée de vie des jetons et prévoir une révocation.",
    ],
    "dirtraversal": [
        "Résoudre le chemin (realpath) et vérifier qu'il reste dans la racine autorisée.",
        "Servir les fichiers statiques via le serveur web, pas via un paramètre utilisateur.",
    ],
    "clickjacking": [
        "Ajouter X-Frame-Options: DENY (ou SAMEORIGIN si un frame interne est requis).",
        "Ajouter Content-Security-Policy: frame-ancestors 'none'.",
    ],
    "dos": [
        "Limiter le nombre de connexions concurrentes et le débit par source.",
        "Placer un reverse proxy avec timeouts (ex. nginx) devant les WebUI.",
        "Isoler le plan de gestion du plan utilisateur 5G.",
    ],
    "db_permissions": [
        "Authentifier toute base (Mongo / MySQL) ; pas de root sans mot de passe.",
        "SHOW GRANTS / roles : retirer FILE, SUPER, dbAdminAnyDatabase s'ils ne sont pas nécessaires.",
        "Sauvegarder et journaliser les accès d'administration.",
    ],
}
