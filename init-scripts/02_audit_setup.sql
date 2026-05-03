-- =============================================================
-- ÉTAPE 1 : TABLE D'AUDIT
-- =============================================================

CREATE TABLE IF NOT EXISTS audit_logs (
    id          SERIAL PRIMARY KEY,
    user_login  VARCHAR(100)  NOT NULL,
    action      VARCHAR(100)  NOT NULL,
    status      VARCHAR(50)   NOT NULL,       -- 'success' | 'failure' | 'blocked'
    ip_address  VARCHAR(45)   DEFAULT NULL,   -- IPv4 ou IPv6
    details     TEXT          DEFAULT NULL,   -- payload brut (ex : tentative d'injection)
    created_at  TIMESTAMP     NOT NULL DEFAULT NOW()
);

-- =============================================================
-- ÉTAPE 2 : RÔLE & UTILISATEUR AUDIT (Moindre Privilège)
-- Un utilisateur dédié qui peut UNIQUEMENT lire audit_logs
-- =============================================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'audit_reader') THEN
        CREATE ROLE audit_reader;
    END IF;
END
$$;

GRANT SELECT ON TABLE audit_logs TO audit_reader;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'audit_user') THEN
        CREATE ROLE audit_user WITH LOGIN PASSWORD 'Audit123!';
    END IF;
END
$$;

GRANT audit_reader TO audit_user;

-- =============================================================
-- ÉTAPE 3 : TABLE UTILISATEURS APPLICATIFS (hachage bcrypt)
-- Stocke les hash bcrypt, jamais les mots de passe en clair
-- =============================================================

CREATE TABLE IF NOT EXISTS app_users (
    id            SERIAL PRIMARY KEY,
    username      VARCHAR(100) UNIQUE NOT NULL,
    password_hash TEXT         NOT NULL,          -- hash bcrypt
    role          VARCHAR(50)  NOT NULL,           -- directeur | conseiller | analyste
    created_at    TIMESTAMP    NOT NULL DEFAULT NOW()
);

-- =============================================================
-- ÉTAPE 4 : DROITS SUR app_users
-- =============================================================

GRANT USAGE, SELECT ON SEQUENCE app_users_id_seq TO directeur;
GRANT USAGE, SELECT ON SEQUENCE app_users_id_seq TO conseiller;

-- Le conseiller peut créer des comptes applicatifs
GRANT SELECT, INSERT, UPDATE ON TABLE app_users TO conseiller;
-- Le directeur a tous les droits
GRANT ALL PRIVILEGES ON TABLE app_users TO directeur;
-- audit_user ne voit pas les mots de passe
-- (aucun droit accordé sur app_users)

-- Séquences nécessaires pour SERIAL
GRANT USAGE, SELECT ON SEQUENCE audit_logs_id_seq TO audit_reader;

-- =============================================================
-- ÉTAPE 5 : DONNÉES DE TEST (événements de démo)
-- =============================================================

INSERT INTO audit_logs (user_login, action, status, details) VALUES
    ('admin',           'login_attempt',  'success', NULL),
    ('injection_test',  'sql_injection',  'blocked', 'Payload: '' OR 1=1 --');
