#!/bin/sh
# An application role that owns its database, and a role that may only read.
set -eu
psql -v ON_ERROR_STOP=1 --username postgres <<SQL
CREATE ROLE app LOGIN PASSWORD '${LAB_DB_PASSWORD}';
CREATE ROLE app_ro LOGIN PASSWORD '${LAB_DB_RO_PASSWORD}';
CREATE ROLE app_mtls LOGIN PASSWORD '${LAB_DB_PASSWORD}';
CREATE DATABASE appdb OWNER app;
CREATE DATABASE otherdb OWNER app;
SQL
psql -v ON_ERROR_STOP=1 --username postgres --dbname appdb <<SQL
CREATE TABLE items (id serial PRIMARY KEY, name text NOT NULL);
ALTER TABLE items OWNER TO app;
INSERT INTO items (name) VALUES ('one'), ('two');
GRANT CONNECT ON DATABASE appdb TO app_ro;
GRANT USAGE ON SCHEMA public TO app_ro;
GRANT SELECT ON items TO app_ro;
GRANT CONNECT ON DATABASE appdb TO app_mtls;
GRANT USAGE ON SCHEMA public TO app_mtls;
GRANT SELECT ON items TO app_mtls;
SQL
# app_mtls is admitted only over TLS and only from a machine that shows a
# certificate signed by the lab authority, in addition to its password.
rules="hostssl all app_mtls all scram-sha-256 clientcert=verify-ca
hostnossl all app_mtls all reject"
printf '%s\n%s\n' "$rules" "$(cat "$PGDATA/pg_hba.conf")" > "$PGDATA/pg_hba.conf"
