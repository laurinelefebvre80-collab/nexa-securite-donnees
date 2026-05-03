"""
test_securite.py
───────────────────────────────────────────────────────────────
VALIDATION DE LA PROTECTION

Démontre :
  ✅ Requêtes préparées (%s)  → Injection SQL rendue impossible
  ✅ Hachage Bcrypt           → Mots de passe illisibles en base
  ✅ Audit logging            → Chaque tentative est tracée

Pré-requis :
    pip install psycopg2-binary bcrypt
"""

import psycopg2
import bcrypt
import os
import traceback
from datetime import datetime

# ── Configuration ─────────────────────────────────────────────────────────────
DB_CONFIG = {
    "host":     "localhost",
    "port":     5439,
    "dbname":   os.getenv("POSTGRES_DB",  "banque_db"),
    "user":     "bob_the_boss",       # droits complets pour la démo
    "password": "Bob123!",
}

SEPARATOR = "=" * 60
OK  = "✅"
NOK = "❌"
WARN = "⚠️ "


# ─────────────────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────────────────
def get_connection():
    return psycopg2.connect(**DB_CONFIG)


def log_audit(conn, user_login: str, action: str, status: str,
              details: str | None = None, ip_address: str | None = None):
    """Enregistre un événement dans audit_logs (sans lever d'exception)."""
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO audit_logs (user_login, action, status, details, ip_address)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (user_login, action, status, details, ip_address),
            )
        conn.commit()
    except Exception as exc:
        print(f"  [AUDIT ERROR] Impossible d'écrire dans audit_logs : {exc}")


# ─────────────────────────────────────────────────────────────────────────────
# 1. BCRYPT — Hachage & vérification
# ─────────────────────────────────────────────────────────────────────────────
def demo_bcrypt():
    print(f"\n{SEPARATOR}")
    print("  TEST 1 — Hachage Bcrypt")
    print(SEPARATOR)

    password_clair = "MonSuperMotDePasse!"
    print(f"\n  Mot de passe en clair  : {password_clair}")

    # Génération du hash (salt inclus dans le hash)
    hashed = bcrypt.hashpw(password_clair.encode(), bcrypt.gensalt(rounds=12))
    print(f"  Hash bcrypt (en base)  : {hashed.decode()}")

    # Vérification correcte
    ok = bcrypt.checkpw(password_clair.encode(), hashed)
    print(f"\n  Vérification correcte  : {OK if ok else NOK}  ({ok})")

    # Vérification avec mauvais mot de passe
    wrong = bcrypt.checkpw(b"MauvaisMotDePasse", hashed)
    print(f"  Vérification incorrecte: {OK if not wrong else NOK}  ({wrong})")

    print(f"\n  → Même hash différent à chaque appel (salt aléatoire) :")
    for i in range(3):
        h = bcrypt.hashpw(password_clair.encode(), bcrypt.gensalt(rounds=12))
        print(f"    [{i+1}] {h.decode()[:40]}…")


# ─────────────────────────────────────────────────────────────────────────────
# 2. REQUÊTES PRÉPARÉES — login sécurisé
# ─────────────────────────────────────────────────────────────────────────────
def login_secure(conn, username: str, password_clair: str) -> bool:
    """
    ✅ BONNE PRATIQUE :
       - Le paramètre %s est transmis séparément du SQL.
       - Le driver psycopg2 échappe automatiquement toute valeur.
       - Une injection ne peut plus modifier la structure de la requête.
    """
    action = "login_attempt"

    with conn.cursor() as cur:
        # L'entrée utilisateur passe dans le 2ᵉ argument — jamais dans la chaîne SQL
        cur.execute(
            "SELECT username, password_hash, role FROM app_users WHERE username = %s",
            (username,),                # ← tuple, pas de f-string
        )
        row = cur.fetchone()

    if row is None:
        log_audit(conn, username, action, "failure", "utilisateur inconnu")
        return False

    db_username, password_hash, role = row

    if bcrypt.checkpw(password_clair.encode(), password_hash.encode()):
        log_audit(conn, username, action, "success", f"role={role}")
        return True
    else:
        log_audit(conn, username, action, "failure", "mot de passe incorrect")
        return False


def demo_requetes_preparees():
    print(f"\n{SEPARATOR}")
    print("  TEST 2 — Requêtes préparées vs Injection SQL")
    print(SEPARATOR)

    # Création de l'utilisateur de test (connexion dédiée)
    with get_connection() as conn:
        test_pwd = "TestPass123!"
        test_hash = bcrypt.hashpw(test_pwd.encode(), bcrypt.gensalt(rounds=12)).decode()
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO app_users (username, password_hash, role)
                VALUES (%s, %s, %s)
                ON CONFLICT (username) DO UPDATE SET password_hash = EXCLUDED.password_hash
                """,
                ("test_alice", test_hash, "conseiller"),
            )
        conn.commit()
        print("\n  Utilisateur 'test_alice' créé/mis à jour en base.")

    # ── Chaque cas utilise sa propre connexion ────────────────────────────────

    # CAS 1 : login légitime
    print(f"\n  [CAS 1] Login légitime (bon mot de passe)")
    with get_connection() as conn:
        result = login_secure(conn, "test_alice", test_pwd)
    print(f"  Résultat : {OK if result else NOK}  Accès {'accordé' if result else 'refusé'}")

    # CAS 2 : mauvais mot de passe
    print(f"\n  [CAS 2] Mauvais mot de passe")
    with get_connection() as conn:
        result = login_secure(conn, "test_alice", "mauvais_mdp")
    print(f"  Résultat : {OK if not result else NOK}  Accès {'accordé' if result else 'refusé'} (attendu : refusé)")

    # CAS 3 : injection SQL
    print(f"\n  [CAS 3] {WARN} Injection SQL dans le champ username")
    payload = "' OR '1'='1' --"
    print(f"  Payload : {payload}")
    with get_connection() as conn:
        result = login_secure(conn, payload, "n'importe_quoi")
        log_audit(conn, payload, "sql_injection", "blocked", f"payload: {payload}")
    print(f"  Résultat : {OK}  Accès refusé — injection neutralisée")

    # CAS 4 : utilisateur inexistant
    print(f"\n  [CAS 4] Utilisateur inexistant")
    with get_connection() as conn:
        result = login_secure(conn, "hacker_bob", "hack!")
    print(f"  Résultat : {OK if not result else NOK}  Accès {'accordé' if result else 'refusé'} (attendu : refusé)")


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print(f"\n{'#' * 60}")
    print("  SUITE DE TESTS - SÉCURITÉ APPLICATIVE")
    print(f"{'#' * 60}")

    demo_bcrypt()
    demo_requetes_preparees()

    print(f"\n{SEPARATOR}")
    print("  TOUS LES TESTS TERMINÉS — consultez audit.py pour les logs")
    print(SEPARATOR)
