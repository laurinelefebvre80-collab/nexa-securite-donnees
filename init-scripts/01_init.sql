-- 1. CRÉATION DES TABLES
CREATE TABLE clients (
    id_client SERIAL PRIMARY KEY,
    nom VARCHAR(100),
    email VARCHAR(100)
);

CREATE TABLE comptes (
    id_compte SERIAL PRIMARY KEY,
    id_client INT REFERENCES clients(id_client),
    solde DECIMAL(15, 2),
    type_compte VARCHAR(50)
);

-- 2. CRÉATION DES RÔLES (RBAC)
CREATE ROLE directeur;
CREATE ROLE conseiller;
CREATE ROLE analyste;

-- 3. ATTRIBUTION DES DROITS (Principe du moindre privilège)
-- Le Directeur a tous les droits sur ces tables
GRANT ALL PRIVILEGES ON TABLE clients, comptes TO directeur;

-- Le Conseiller peut voir et modifier, mais pas supprimer les tables
GRANT SELECT, INSERT, UPDATE ON TABLE clients, comptes TO conseiller;

-- L'Analyste peut uniquement voir les données (Lecture seule)
GRANT SELECT ON TABLE clients, comptes TO analyste;

-- 4. CRÉATION DES UTILISATEURS
CREATE ROLE bob_the_boss WITH LOGIN PASSWORD 'Bob123!';
CREATE ROLE alice_the_advisor WITH LOGIN PASSWORD 'Alice123!';
CREATE ROLE charlie_the_analyst WITH LOGIN PASSWORD 'Charlie123!';
CREATE ROLE dave_the_intern WITH LOGIN PASSWORD 'Dave123!';

GRANT directeur TO bob_the_boss;
GRANT conseiller TO alice_the_advisor;
GRANT analyste TO charlie_the_analyst;
GRANT analyste TO dave_the_intern; -- Dave est un stagiaire, il a les mêmes droits que Charlie (Analyste)

-- 5. REVOQUER LES DROITS (Dave a fini son stage, il n'a plus besoin d'accéder aux données)
REVOKE analyste FROM dave_the_intern;
