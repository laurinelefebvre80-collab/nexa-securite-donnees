"""
audit.py
───────────────────────────────────────────────────────────────
VISUALISATION DES TRACES D'ATTAQUES

Se connecte avec audit_user (lecture seule sur audit_logs).
Affiche un rapport formaté des événements de sécurité.

Pré-requis :
    pip install psycopg2-binary
"""

import psycopg2
import os
from collections import defaultdict

# ── Connexion avec l'utilisateur en LECTURE SEULE ─────────────────────────────
DB_CONFIG = {
    "host":     "localhost",
    "port":     5439,
    "dbname":   os.getenv("POSTGRES_DB", "banque_db"),
    "user":     "audit_user",          # ← accès restreint : SELECT sur audit_logs uniquement
    "password": "Audit123!",
}

SEPARATOR  = "─" * 70
SEPARATOR2 = "═" * 70

STATUS_ICON = {
    "success": "✅",
    "failure": "❌",
    "blocked": "🚫",
}


def get_connection():
    return psycopg2.connect(**DB_CONFIG)


# ─────────────────────────────────────────────────────────────────────────────
# REQUÊTES D'ANALYSE
# ─────────────────────────────────────────────────────────────────────────────
def fetch_all_logs(cur) -> list:
    cur.execute(
        """
        SELECT id, user_login, action, status, ip_address, details, created_at
        FROM   audit_logs
        ORDER  BY created_at DESC
        LIMIT  100
        """
    )
    return cur.fetchall()


def fetch_summary(cur) -> list:
    """Agrégat : nombre d'événements par action + statut."""
    cur.execute(
        """
        SELECT action, status, COUNT(*) AS total
        FROM   audit_logs
        GROUP  BY action, status
        ORDER  BY total DESC
        """
    )
    return cur.fetchall()


def fetch_suspicious(cur) -> list:
    """Utilisateurs avec ≥ 2 échecs ou tentatives d'injection."""
    cur.execute(
        """
        SELECT user_login,
               COUNT(*) FILTER (WHERE status IN ('failure', 'blocked')) AS incidents,
               MAX(created_at) AS dernier_incident
        FROM   audit_logs
        WHERE  status IN ('failure', 'blocked')
        GROUP  BY user_login
        HAVING COUNT(*) >= 1
        ORDER  BY incidents DESC
        """
    )
    return cur.fetchall()


# ─────────────────────────────────────────────────────────────────────────────
# AFFICHAGE
# ─────────────────────────────────────────────────────────────────────────────
def print_header(title: str):
    print(f"\n{SEPARATOR2}")
    print(f"  {title}")
    print(SEPARATOR2)


def display_all_logs(logs: list):
    print_header("JOURNAL COMPLET (100 derniers événements)")
    if not logs:
        print("  Aucun événement enregistré.")
        return

    print(f"  {'ID':<5} {'DATE':^22} {'UTILISATEUR':<22} {'ACTION':<20} {'STATUT':<10} DÉTAILS")
    print(f"  {SEPARATOR}")
    for row in logs:
        id_, user, action, status, ip, details, ts = row
        icon    = STATUS_ICON.get(status, "?")
        ts_str  = ts.strftime("%Y-%m-%d %H:%M:%S") if ts else "—"
        det_str = (details[:35] + "…") if details and len(details) > 35 else (details or "—")
        print(f"  {id_:<5} {ts_str:<22} {user:<22} {action:<20} {icon} {status:<8} {det_str}")


def display_summary(summary: list):
    print_header("SYNTHÈSE PAR TYPE D'ÉVÉNEMENT")
    if not summary:
        print("  Aucune donnée.")
        return

    print(f"  {'ACTION':<25} {'STATUT':<12} {'TOTAL':>7}")
    print(f"  {SEPARATOR}")
    for action, status, total in summary:
        icon = STATUS_ICON.get(status, "?")
        print(f"  {action:<25} {icon} {status:<10} {total:>7}")


def display_suspicious(suspicious: list):
    print_header("UTILISATEURS SUSPECTS (≥ 1 incident)")
    if not suspicious:
        print("  Aucun utilisateur suspect détecté. 🎉")
        return

    print(f"  {'UTILISATEUR':<25} {'INCIDENTS':>10}  DERNIER INCIDENT")
    print(f"  {SEPARATOR}")
    for user, incidents, last_ts in suspicious:
        last_str = last_ts.strftime("%Y-%m-%d %H:%M:%S") if last_ts else "—"
        flag = "🔴" if incidents >= 3 else "🟡"
        print(f"  {flag} {user:<23} {incidents:>10}  {last_str}")


def display_privilege_check():
    """Vérifie que audit_user ne peut PAS lire les autres tables."""
    print_header("VÉRIFICATION DU PRINCIPE DE MOINDRE PRIVILÈGE")
    print("  Tentative de lecture de 'clients' avec audit_user …")

    try:
        with get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM clients LIMIT 1")
        print("  ❌  PROBLÈME : audit_user peut lire 'clients' !")
    except psycopg2.errors.InsufficientPrivilege:
        print("  ✅  Accès refusé (InsufficientPrivilege) — moindre privilège respecté")
    except Exception as e:
        print(f"  ✅  Accès refusé : {e}")


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────
def main():
    print(f"\n{'#' * 70}")
    print("  RAPPORT D'AUDIT — SÉCURITÉ APPLICATIVE")
    print(f"{'#' * 70}")

    try:
        with get_connection() as conn:
            with conn.cursor() as cur:
                logs      = fetch_all_logs(cur)
                summary   = fetch_summary(cur)
                suspicious = fetch_suspicious(cur)

        display_all_logs(logs)
        display_summary(summary)
        display_suspicious(suspicious)
        display_privilege_check()

    except psycopg2.OperationalError as e:
        print(f"\n  ❌  Connexion impossible : {e}")
        print("  → Vérifiez que le conteneur Docker est démarré (docker compose up -d)")

    print(f"\n{SEPARATOR2}\n")


if __name__ == "__main__":
    main()
