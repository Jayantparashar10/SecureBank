-- Runs once, when the local Postgres container starts with an empty volume.
-- Mirrors the Neon setup: sb_migrator owns the schema (used only by goose),
-- sb_app is the runtime role. Passwords are for this local container only.
CREATE ROLE sb_migrator LOGIN PASSWORD 'sb_migrator_local';
CREATE ROLE sb_app LOGIN PASSWORD 'sb_app_local';

-- In Postgres 15+ the database owner owns the public schema, so sb_migrator
-- can create tables and the trusted citext extension.
ALTER DATABASE securebank OWNER TO sb_migrator;

-- Integration tests share securebank_test. The up/down migration test drops
-- every table, and the cron test cleans whole tables and needs nothing else
-- writing while it checks that a second run changes nothing, so each gets a
-- database of its own.
CREATE DATABASE securebank_test OWNER sb_migrator;
CREATE DATABASE securebank_migrate_test OWNER sb_migrator;
CREATE DATABASE securebank_cron_test OWNER sb_migrator;
