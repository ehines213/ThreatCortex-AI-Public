\set ON_ERROR_STOP on
\set VERBOSITY terse
SELECT 'CREATE DATABASE threatcortex' WHERE NOT EXISTS
  (SELECT FROM pg_database WHERE datname = 'threatcortex') \gexec
\connect threatcortex
BEGIN;
SET LOCAL log_statement = 'none';
SET LOCAL log_min_error_statement = 'panic';
\set migration_verifier `cat /run/secrets/migration_verifier`
\set runtime_verifier `cat /run/secrets/runtime_verifier`
\set api_verifier `cat /run/secrets/api_verifier`
SELECT bool_and(value LIKE 'SCRAM-SHA-256$%') AS valid FROM
  (VALUES (:'migration_verifier'), (:'runtime_verifier'), (:'api_verifier')) AS v(value) \gset
\if :valid
SELECT format('CREATE ROLE %I LOGIN', role_name)
FROM (VALUES ('tc_migration'), ('tc_runtime'), ('tc_api')) AS r(role_name)
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname=role_name) \gexec
ALTER ROLE tc_migration PASSWORD :'migration_verifier';
ALTER ROLE tc_runtime PASSWORD :'runtime_verifier';
ALTER ROLE tc_api PASSWORD :'api_verifier' CONNECTION LIMIT 12;
ALTER ROLE tc_migration SET search_path = intelligence;
ALTER ROLE tc_runtime SET search_path = intelligence;
ALTER ROLE tc_api SET search_path = intelligence;
ALTER ROLE tc_api SET default_transaction_read_only = on;
REVOKE ALL ON DATABASE threatcortex FROM PUBLIC;
GRANT CONNECT ON DATABASE threatcortex TO tc_migration, tc_runtime, tc_api;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS intelligence AUTHORIZATION tc_migration;
GRANT USAGE ON SCHEMA intelligence TO tc_runtime;
COMMIT;
\else
ROLLBACK;
DO $$ BEGIN RAISE EXCEPTION 'Invalid provisioning material'; END $$;
\endif
