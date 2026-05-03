"""
backup.py
───────────────────────────────────────────────────────────────
SAUVEGARDE AUTOMATISÉE — pg_dump via Docker

Génère un fichier .sql horodaté en appelant pg_dump
à l'intérieur du conteneur postgres-banque.

Fonctionnalités :
  - Export SQL complet (schéma + données)
  - Rotation automatique : conserve les N dernières sauvegardes
  - Rapport de taille et chemin du fichier produit
  - Journalisation dans audit_logs

Pré-requis :
  - Docker disponible dans le PATH
  - Conteneur `postgres-banque` en cours d'exécution
  - pip install psycopg2-binary
"""

import subprocess
import os
import sys
import glob
import psycopg2
from datetime import datetime
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

# ── Configuration ─────────────────────────────────────────────────────────────
CONTAINER_NAME  = "postgres-banque"
POSTGRES_DB     = os.getenv("POSTGRES_DB")
POSTGRES_USER   = os.getenv("POSTGRES_USER")
POSTGRES_PASS   = os.getenv("POSTGRES_PASSWORD")

# Dossier de destination (créé si absent)
BACKUP_DIR      = Path("./backups")
KEEP_LAST_N     = 5          # nombre de sauvegardes à conserver

# Connexion audit (bob a les droits d'écriture sur audit_logs)
DB_CONFIG_AUDIT = {
    "host":     "localhost",
    "port":     5439,
    "dbname":   POSTGRES_DB,
    "user":     "bob_the_boss",
    "password": "Bob123!",
}

SEPARATOR = "=" * 60


# ─────────────────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────────────────
def log_audit(action: str, status: str, details: str | None = None):
    """Écrit un événement dans audit_logs (sans planter le backup si KO)."""
    try:
        with psycopg2.connect(**DB_CONFIG_AUDIT) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO audit_logs (user_login, action, status, details)
                    VALUES (%s, %s, %s, %s)
                    """,
                    ("backup_script", action, status, details),
                )
            conn.commit()
    except Exception as e:
        print(f"  [AUDIT WARNING] Impossible de journaliser : {e}")


def sizeof_fmt(num: int) -> str:
    """Convertit des octets en unité lisible."""
    for unit in ("o", "Ko", "Mo", "Go"):
        if abs(num) < 1024.0:
            return f"{num:.1f} {unit}"
        num /= 1024.0
    return f"{num:.1f} To"


def rotate_backups():
    """Supprime les plus anciens fichiers si on dépasse KEEP_LAST_N."""
    files = sorted(BACKUP_DIR.glob("backup_*.sql"), key=os.path.getmtime)
    to_delete = files[: max(0, len(files) - KEEP_LAST_N)]
    for f in to_delete:
        f.unlink()
        print(f"  [ROTATION] Ancienne sauvegarde supprimée : {f.name}")
    return len(to_delete)


# ─────────────────────────────────────────────────────────────────────────────
# SAUVEGARDE PRINCIPALE
# ─────────────────────────────────────────────────────────────────────────────
def run_backup() -> Path | None:
    """
    Exécute pg_dump dans le conteneur Docker et récupère le fichier SQL.
    Retourne le chemin du fichier créé, ou None en cas d'échec.
    """
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)

    timestamp   = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename    = f"backup_{POSTGRES_DB}_{timestamp}.sql"
    output_path = BACKUP_DIR / filename

    # Commande : pg_dump s'exécute dans le conteneur, stdout redirigé vers le fichier local
    cmd = [
        "docker", "exec",
        "-e", f"PGPASSWORD={POSTGRES_PASS}",   # évite la saisie interactive
        CONTAINER_NAME,
        "pg_dump",
        "-U", POSTGRES_USER,
        "-d", POSTGRES_DB,
        "--no-owner",           # rend le dump portable
        "--no-acl",             # exclut les GRANT/REVOKE spécifiques à cet env
        "--clean",              # DROP + CREATE pour faciliter la restauration
        "--if-exists",
    ]

    print(f"\n  Exécution : {' '.join(cmd[:5])} pg_dump …")

    try:
        with open(output_path, "w", encoding="utf-8") as f:
            result = subprocess.run(
                cmd,
                stdout=f,
                stderr=subprocess.PIPE,
                text=True,
                timeout=120,        # abandon après 2 min
            )

        if result.returncode != 0:
            error_msg = result.stderr.strip()
            print(f"  ❌  pg_dump a échoué (code {result.returncode}) :")
            print(f"      {error_msg}")
            output_path.unlink(missing_ok=True)
            log_audit("backup", "failure", error_msg[:500])
            return None

        size = output_path.stat().st_size
        print(f"  ✅  Sauvegarde créée : {output_path}")
        print(f"      Taille : {sizeof_fmt(size)}")
        log_audit("backup", "success", f"fichier={filename}, taille={sizeof_fmt(size)}")
        return output_path

    except FileNotFoundError:
        msg = "Docker introuvable dans le PATH. Vérifiez votre installation."
        print(f"  ❌  {msg}")
        log_audit("backup", "failure", msg)
        return None

    except subprocess.TimeoutExpired:
        msg = "pg_dump a dépassé le délai d'attente (120 s)."
        print(f"  ❌  {msg}")
        log_audit("backup", "failure", msg)
        output_path.unlink(missing_ok=True)
        return None


# ─────────────────────────────────────────────────────────────────────────────
# RAPPORT
# ─────────────────────────────────────────────────────────────────────────────
def display_backups():
    """Liste toutes les sauvegardes présentes."""
    files = sorted(BACKUP_DIR.glob("backup_*.sql"), key=os.path.getmtime, reverse=True)
    print(f"\n  {'NOM DU FICHIER':<45} {'TAILLE':>10}  DATE")
    print(f"  {'─' * 75}")
    if not files:
        print("  Aucune sauvegarde trouvée.")
        return
    for f in files:
        stat    = f.stat()
        ts      = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
        print(f"  {f.name:<45} {sizeof_fmt(stat.st_size):>10}  {ts}")


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────
def main():
    print(SEPARATOR)
    print("  SAUVEGARDE AUTOMATISÉE — pg_dump")
    print(SEPARATOR)

    backup_file = run_backup()

    if backup_file:
        deleted = rotate_backups()
        if deleted:
            print(f"  [ROTATION] {deleted} ancien(s) fichier(s) supprimé(s).")

    print(f"\n{SEPARATOR}")
    print("  INVENTAIRE DES SAUVEGARDES DISPONIBLES")
    print(SEPARATOR)
    display_backups()

    print(f"\n{SEPARATOR}")
    if backup_file:
        print("  ✅  Backup terminé avec succès.")
        print(f"      Restauration : psql -U {POSTGRES_USER} -d {POSTGRES_DB} < {backup_file}")
    else:
        print("  ❌  Backup échoué — consultez les messages ci-dessus.")
    print(SEPARATOR)

    sys.exit(0 if backup_file else 1)


if __name__ == "__main__":
    main()
