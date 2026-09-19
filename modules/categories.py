"""Catégories du tableau 3.4 (mémoire) et fichiers *_result.txt associés."""

from __future__ import annotations

CATEGORIES: tuple[str, ...] = (
    "dictionary",
    "bruteforce",
    "sqli",
    "nosqli",
    "jwt",
    "dirtraversal",
    "clickjacking",
    "dos",
    "db_permissions",
)

LABELS_FR: dict[str, str] = {
    "dictionary": "Attaque par dictionnaire",
    "bruteforce": "Force brute",
    "sqli": "Injection SQL",
    "nosqli": "Injection NoSQL",
    "jwt": "Robustesse JWT",
    "dirtraversal": "Traversée de répertoire",
    "clickjacking": "Détournement de clics (clickjacking)",
    "dos": "DoS / DDoS",
    "db_permissions": "Fuite d'autorisations BDD",
}

# Premier fichier présent gagne. CATEGORY: dans le fichier prime sur le nom.
CATEGORY_FILES: dict[str, tuple[str, ...]] = {
    "dictionary": ("dictionary_result.txt",),
    "bruteforce": ("bruteforce_result.txt", "hydra_result.txt"),
    "sqli": ("sqlmap_result.txt", "sqli_result.txt"),
    "nosqli": ("nosql_result.txt", "nosqli_result.txt"),
    "jwt": ("jwt_result.txt",),
    "dirtraversal": ("dirtraversal_result.txt",),
    "clickjacking": ("clickjacking_result.txt",),
    "dos": ("dos_result.txt",),
    "db_permissions": ("db_permissions_result.txt", "db_permissions_raw.txt"),
}

EVIDENCE_MAX_CHARS = 4000
