# Sécurité des données

## Initialiser la DB

Fichiers:
- `.env`
- `docker-compose.yml`
- `init-scripts\01_init.sql`

```bash
docker compose up
```

[TODO] 01_init.sql avec RBAC



## Tests des permissions

Fichiers:
- `.env`
- `requirements.txt`
- `test_permissions.py`

```bash
# Création du virtualenv
python -m venv .venv
 
# Activation du virtualenv
.venv\Scripts\Activate.ps1
 
# Installation des dépendances
pip install --quiet -r requirements.txt
 
# Lancement des tests de permissions
python test_permissions.py

deactivate
```

[TODO] resultats



## Mise à jour de la DB avec Prévention & Audit

Fichiers:
- `init-scripts\02_audit_setup.sql`

```bash
docker cp init-scripts\02_audit_setup.sql postgres-banque:/tmp/02_audit_setup.sql
docker exec -i postgres-banque psql -U <POSTGRES_USER> -d <POSTGRES_DB> -f /tmp/02_audit_setup.sql
```



## Démonstration de la vulnérabilité initiale

Fichiers:
- `injectionsql.py`

```bash
python injectionsql.py
```



## Validation de la protection

Fichiers:
- `test_securite.py`

```bash
python test_securite.py
```



## Visualiser les traces

Fichiers:
- `audit.py`

```bash
python audit.py
```



## Backup

Fichiers:
- `backup.py`

Génère `backups/backup_banque_db_YYYYMMDD_HHMMSS.sql` et conserve les 5 derniers.

```bash
python backup.py
```
