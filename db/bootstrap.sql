\set ON_ERROR_STOP on
\getenv migration_password MIGRATION_PASSWORD
\getenv runtime_password RUNTIME_PASSWORD
BEGIN;
SET LOCAL log_statement = 'none';
SET LOCAL log_min_error_statement = 'panic';
CREATE ROLE tc_migration LOGIN PASSWORD :'migration_password';
CREATE ROLE tc_runtime LOGIN PASSWORD :'runtime_password';
REVOKE ALL ON DATABASE :"DBNAME" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"DBNAME" TO tc_migration, tc_runtime;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA intelligence AUTHORIZATION tc_migration;
GRANT USAGE ON SCHEMA intelligence TO tc_runtime;
ALTER ROLE tc_migration SET search_path = intelligence;
ALTER ROLE tc_runtime SET search_path = intelligence;
\ir api-role.inc
COMMIT;
