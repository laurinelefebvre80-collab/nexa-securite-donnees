#!/usr/bin/env python3
"""
Script de test des droits PostgreSQL (RBAC)
Teste les permissions de chaque utilisateur sur les tables clients et comptes.
"""

import os
import psycopg2
from psycopg2 import OperationalError, errors
from dotenv import load_dotenv

load_dotenv()

# ── Configuration ──────────────────────────────────────────────────────────────

ADMIN_USER = os.getenv("POSTGRES_USER")
ADMIN_PASS = os.getenv("POSTGRES_PASSWORD")
DB_HOST    = os.getenv("DB_HOST")
DB_PORT    = os.getenv("DB_PORT")
DB_NAME    = os.getenv("POSTGRES_DB")

USERS = {
    "bob_the_boss":       os.getenv("BOB_PASSWORD",    "Bob123!"),
    "alice_the_advisor":  os.getenv("ALICE_PASSWORD",  "Alice123!"),
    "charlie_the_analyst":os.getenv("CHARLIE_PASSWORD","Charlie123!"),
    "dave_the_intern":    os.getenv("DAVE_PASSWORD",   "Dave123!"),
}

TABLES = ["clients", "comptes"]

# Droits attendus par utilisateur : (table, opération) → True/False
EXPECTED = {
    "bob_the_boss": {
        ("clients", "SELECT"): True,
        ("clients", "INSERT"): True,
        ("clients", "UPDATE"): True,
        ("clients", "DELETE"): True,
        ("comptes",  "SELECT"): True,
        ("comptes",  "INSERT"): True,
        ("comptes",  "UPDATE"): True,
        ("comptes",  "DELETE"): True,
    },
    "alice_the_advisor": {
        ("clients", "SELECT"): True,
        ("clients", "INSERT"): True,
        ("clients", "UPDATE"): True,
        ("clients", "DELETE"): False,
        ("comptes",  "SELECT"): True,
        ("comptes",  "INSERT"): True,
        ("comptes",  "UPDATE"): True,
        ("comptes",  "DELETE"): False,
    },
    "charlie_the_analyst": {
        ("clients", "SELECT"): True,
        ("clients", "INSERT"): False,
        ("clients", "UPDATE"): False,
        ("clients", "DELETE"): False,
        ("comptes",  "SELECT"): True,
        ("comptes",  "INSERT"): False,
        ("comptes",  "UPDATE"): False,
        ("comptes",  "DELETE"): False,
    },
    "dave_the_intern": {
        ("clients", "SELECT"): False,   # stage terminé → révoqué
        ("clients", "INSERT"): False,
        ("clients", "UPDATE"): False,
        ("clients", "DELETE"): False,
        ("comptes",  "SELECT"): False,
        ("comptes",  "INSERT"): False,
        ("comptes",  "UPDATE"): False,
        ("comptes",  "DELETE"): False,
    },
}

# ── Helpers ────────────────────────────────────────────────────────────────────

ANSI = {
    "green":  "\033[92m",
    "red":    "\033[91m",
    "yellow": "\033[93m",
    "cyan":   "\033[96m",
    "bold":   "\033[1m",
    "reset":  "\033[0m",
}

def c(color, text):
    return f"{ANSI[color]}{text}{ANSI['reset']}"

def get_conn(user, password):
    return psycopg2.connect(
        host=DB_HOST, port=DB_PORT, dbname=DB_NAME,
        user=user, password=password,
        connect_timeout=5,
    )

def setup_test_data(admin_conn):
    """Insère une ligne de test dans chaque table (ignorée si déjà présente)."""
    with admin_conn.cursor() as cur:
        cur.execute("""
            INSERT INTO clients (nom, email)
            VALUES ('Test User', 'test@example.com')
            ON CONFLICT DO NOTHING
        """)
        cur.execute("""
            INSERT INTO comptes (id_client, solde, type_compte)
            SELECT id_client, 0, 'courant'
            FROM clients
            WHERE email = 'test@example.com'
            LIMIT 1
            ON CONFLICT DO NOTHING
        """)
    admin_conn.commit()

def cleanup_test_data(admin_conn):
    """Supprime les données insérées par ce script."""
    with admin_conn.cursor() as cur:
        cur.execute("DELETE FROM comptes WHERE type_compte = 'courant' AND solde = 0")
        cur.execute("DELETE FROM clients WHERE email = 'test@example.com'")
    admin_conn.commit()

# ── Testeurs d'opérations ──────────────────────────────────────────────────────

def try_select(cur, table):
    cur.execute(f"SELECT * FROM {table} LIMIT 1")

def try_insert(cur, table):
    if table == "clients":
        cur.execute("INSERT INTO clients (nom, email) VALUES ('_rbac_test_', '_rbac_@test.com')")
    else:
        cur.execute("""
            INSERT INTO comptes (id_client, solde, type_compte)
            SELECT id_client, -1, '_rbac_test_'
            FROM clients LIMIT 1
        """)

def try_update(cur, table):
    if table == "clients":
        cur.execute("UPDATE clients SET nom = nom WHERE 1=0")
    else:
        cur.execute("UPDATE comptes SET solde = solde WHERE 1=0")

def try_delete(cur, table):
    cur.execute(f"DELETE FROM {table} WHERE 1=0")

OPERATIONS = {
    "SELECT": try_select,
    "INSERT": try_insert,
    "UPDATE": try_update,
    "DELETE": try_delete,
}

def test_operation(conn, table, op):
    """Retourne True si l'opération est autorisée, False sinon."""
    try:
        with conn.cursor() as cur:
            OPERATIONS[op](cur, table)
        conn.rollback()   # on ne conserve jamais les données de test
        return True
    except errors.InsufficientPrivilege:
        conn.rollback()
        return False
    except Exception as e:
        conn.rollback()
        # Toute autre erreur (constraint, etc.) signifie que le droit existe
        return True

# ── Runner principal ───────────────────────────────────────────────────────────

def run_tests():
    print(c("bold", "\n╔══════════════════════════════════════════════╗"))
    print(c("bold",   "║     TEST DES DROITS POSTGRESQL (RBAC)        ║"))
    print(c("bold",   "╚══════════════════════════════════════════════╝\n"))

    # Connexion admin
    try:
        admin_conn = get_conn(ADMIN_USER, ADMIN_PASS)
        admin_conn.autocommit = False
        print(c("green", f"✔ Connexion admin OK ({ADMIN_USER}@{DB_HOST}/{DB_NAME})\n"))
    except OperationalError as e:
        print(c("red", f"✘ Impossible de se connecter en admin : {e}"))
        return

    setup_test_data(admin_conn)

    total = passed = failed = 0
    results_summary = []

    for username, password in USERS.items():
        print(c("cyan", f"━━━ {username} ━━━"))

        # Tentative de connexion
        try:
            conn = get_conn(username, password)
            conn.autocommit = False
            print(c("green", "  ✔ Connexion réussie"))
        except OperationalError as e:
            msg = f"  ✘ Connexion impossible : {e}"
            print(c("red", msg))
            # Si dave ne peut pas se connecter du tout, c'est aussi un résultat valide
            # On marque tous ses tests comme "connexion refusée"
            results_summary.append((username, "CONNEXION", "—", False, "Connexion refusée"))
            total += 1
            failed += 1
            continue

        for table in TABLES:
            for op, _ in OPERATIONS.items():
                total += 1
                allowed = test_operation(conn, table, op)
                expected = EXPECTED.get(username, {}).get((table, op), None)

                if expected is None:
                    status = c("yellow", "?  INCONNU  ")
                    label = "?"
                elif allowed == expected:
                    status = c("green",  "✔  OK       ")
                    label = "✔"
                    passed += 1
                else:
                    status = c("red",    "✘  ÉCHEC    ")
                    label = "✘"
                    failed += 1

                allowed_str = c("green", "autorisé") if allowed else c("red", "refusé")
                expected_str = ""
                if expected is not None:
                    expected_str = f"  (attendu: {'autorisé' if expected else 'refusé'})"

                print(f"  {status}  {table:<10} {op:<8} → {allowed_str}{expected_str}")
                results_summary.append((username, table, op, allowed == expected, label))

        conn.close()
        print()

    cleanup_test_data(admin_conn)
    admin_conn.close()

    # ── Récapitulatif ──
    print(c("bold", "╔══════════════════════════════════════════════╗"))
    print(c("bold", "║               RÉCAPITULATIF                  ║"))
    print(c("bold", "╚══════════════════════════════════════════════╝"))
    print(f"  Total  : {total}")
    print(f"  {c('green', f'Réussis : {passed}')}")
    print(f"  {c('red',   f'Échoués : {failed}')}")

    if failed == 0:
        print(c("green", "\n  🎉 Tous les droits sont correctement configurés !\n"))
    else:
        print(c("red", f"\n  ⚠  {failed} test(s) ne correspondent pas aux droits attendus.\n"))

if __name__ == "__main__":
    run_tests()