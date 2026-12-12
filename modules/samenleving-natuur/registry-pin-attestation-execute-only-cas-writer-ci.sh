#!/usr/bin/env bash
# CI-only: authenticated EXECUTE-only attestation CAS capability.
set -euo pipefail
if [[ "$CITADEL_EPHEMERAL_CI_ONLY" != 1 || "$PGHOST" != 127.0.0.1 ||
 "$PGPORT" != 5432 || "$PGDATABASE" != postgres || "$PGUSER" != postgres ]]; then
 echo 'DENY: isolated localhost PostgreSQL CI only' >&2; exit 64
fi
writer=citadel_attest_cas_writer_ci
password="$(openssl rand -hex 24)"
cleanup(){
 psql -X -q -v ON_ERROR_STOP=1 <<'SQL' >/dev/null 2>&1 || true
DROP SCHEMA IF EXISTS citadel_attest_cas_auth_ci CASCADE;
DROP ROLE IF EXISTS citadel_attest_cas_writer_ci;
DROP ROLE IF EXISTS citadel_attest_cas_owner_ci;
SQL
}
trap cleanup EXIT
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE citadel_attest_cas_owner_ci NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE SCHEMA citadel_attest_cas_auth_ci AUTHORIZATION citadel_attest_cas_owner_ci;
CREATE TABLE citadel_attest_cas_auth_ci.floor(
 registry_key text NOT NULL,attestor_fingerprint char(64) NOT NULL,
 sequence bigint NOT NULL CHECK(sequence>0),
 attestation_sha256 char(64) NOT NULL,revision bigint NOT NULL CHECK(revision>0),
 PRIMARY KEY(registry_key,attestor_fingerprint));
CREATE TABLE citadel_attest_cas_auth_ci.transitions(
 registry_key text NOT NULL,attestor_fingerprint char(64) NOT NULL,
 revision bigint NOT NULL,prior_sequence bigint NOT NULL,next_sequence bigint NOT NULL,
 prior_attestation_sha256 char(64) NOT NULL,next_attestation_sha256 char(64) NOT NULL,
 PRIMARY KEY(registry_key,attestor_fingerprint,revision));
ALTER TABLE citadel_attest_cas_auth_ci.floor OWNER TO citadel_attest_cas_owner_ci;
ALTER TABLE citadel_attest_cas_auth_ci.transitions OWNER TO citadel_attest_cas_owner_ci;
INSERT INTO citadel_attest_cas_auth_ci.floor VALUES('citadel-draft',repeat('a',64),19,repeat('b',64),1);
CREATE FUNCTION citadel_attest_cas_auth_ci.advance(
 p_registry text,p_attestor text,p_prior_seq bigint,p_prior_hash text,
 p_revision bigint,p_next_seq bigint,p_next_hash text)
 RETURNS text LANGUAGE plpgsql SECURITY DEFINER
 SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE old_row citadel_attest_cas_auth_ci.floor%ROWTYPE;
 BEGIN
 IF p_registry IS NULL OR p_registry !~ '^[a-z0-9-]{3,80}$' OR
    p_attestor IS NULL OR p_attestor !~ '^[0-9a-f]{64}$' OR
    p_prior_hash IS NULL OR p_prior_hash !~ '^[0-9a-f]{64}$' OR
    p_next_hash IS NULL OR p_next_hash !~ '^[0-9a-f]{64}$' OR
    p_prior_seq IS NULL OR p_prior_seq<1 OR
    p_next_seq IS NULL OR p_next_seq<1 OR
    p_revision IS NULL OR p_revision<1
 THEN RETURN 'DENY_INVALID'; END IF;
 SELECT * INTO old_row FROM citadel_attest_cas_auth_ci.floor
 WHERE registry_key=p_registry AND attestor_fingerprint=p_attestor FOR UPDATE;
 IF NOT FOUND THEN RETURN 'DENY_UNPINNED_ATTESTOR'; END IF;
 IF p_next_seq<old_row.sequence THEN RETURN 'DENY_SEQUENCE_ROLLBACK'; END IF;
 IF p_next_seq=old_row.sequence THEN
  IF p_next_hash=old_row.attestation_sha256 THEN RETURN 'DENY_REPLAY'; END IF;
  RETURN 'DENY_SEQUENCE_FORK'; END IF;
 IF p_prior_seq<>old_row.sequence OR p_prior_hash<>old_row.attestation_sha256 OR
    p_revision<>old_row.revision THEN RETURN 'DENY_STALE_PREDECESSOR'; END IF;
 IF p_next_seq<>old_row.sequence+1 THEN RETURN 'DENY_SEQUENCE_GAP'; END IF;
 UPDATE citadel_attest_cas_auth_ci.floor SET sequence=p_next_seq,
 attestation_sha256=p_next_hash,revision=old_row.revision+1
 WHERE registry_key=p_registry AND attestor_fingerprint=p_attestor;
 INSERT INTO citadel_attest_cas_auth_ci.transitions VALUES(
 p_registry,p_attestor,old_row.revision+1,old_row.sequence,p_next_seq,
 old_row.attestation_sha256,p_next_hash);
 RETURN 'ADVANCED_EVIDENCE_ONLY';
 END $fn$;
ALTER FUNCTION citadel_attest_cas_auth_ci.advance(text,text,bigint,text,bigint,bigint,text)
 OWNER TO citadel_attest_cas_owner_ci;
REVOKE ALL ON SCHEMA citadel_attest_cas_auth_ci FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA citadel_attest_cas_auth_ci FROM PUBLIC;
REVOKE ALL ON FUNCTION citadel_attest_cas_auth_ci.advance(
 text,text,bigint,text,bigint,bigint,text) FROM PUBLIC;
SQL
psql -X -q -v ON_ERROR_STOP=1 -c \
 "CREATE ROLE citadel_attest_cas_writer_ci LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '$password';"
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
GRANT USAGE ON SCHEMA citadel_attest_cas_auth_ci TO citadel_attest_cas_writer_ci;
GRANT EXECUTE ON FUNCTION citadel_attest_cas_auth_ci.advance(
 text,text,bigint,text,bigint,bigint,text) TO citadel_attest_cas_writer_ci;
SQL
writer_sql(){
 PGUSER="$writer" PGPASSWORD="$password" psql -X -qAt -v ON_ERROR_STOP=1 "$@"
}
identity="$(writer_sql -c "SELECT session_user||'|'||current_user||'|'||
 CASE WHEN rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication
 THEN 'PRIVILEGED' ELSE 'UNPRIVILEGED' END FROM pg_roles WHERE rolname=current_user")"
[[ "$identity" == "$writer|$writer|UNPRIVILEGED" ]] ||
 { echo "FAIL: writer login identity $identity" >&2; exit 1; }
deny_sql(){
 if writer_sql -c "$2" >/dev/null 2>&1; then
  echo "FAIL: unauthorized $1 accepted" >&2; exit 1; fi
}
deny_sql SELECT_FLOOR 'SELECT * FROM citadel_attest_cas_auth_ci.floor;'
deny_sql SELECT_HISTORY 'SELECT * FROM citadel_attest_cas_auth_ci.transitions;'
deny_sql INSERT "INSERT INTO citadel_attest_cas_auth_ci.floor VALUES('forged',repeat('f',64),1,repeat('f',64),1);"
deny_sql UPDATE 'UPDATE citadel_attest_cas_auth_ci.floor SET sequence=99;'
deny_sql DELETE 'DELETE FROM citadel_attest_cas_auth_ci.floor;'
deny_sql TRUNCATE 'TRUNCATE citadel_attest_cas_auth_ci.floor;'
deny_sql HISTORY_FORGERY "INSERT INTO citadel_attest_cas_auth_ci.transitions VALUES('forged',repeat('f',64),1,1,2,repeat('f',64),repeat('f',64));"
deny_sql CREATE 'CREATE TABLE citadel_attest_cas_auth_ci.forgery(x integer);'
deny_sql OWNER 'SET ROLE citadel_attest_cas_owner_ci;'
deny_sql ADMIN 'SET ROLE postgres;'
deny_sql ALTER "ALTER ROLE $writer SUPERUSER;"
deny_sql SECRETS 'SELECT * FROM pg_authid;'
if PGUSER="$writer" PGPASSWORD=bad_password \
 psql -X -qAt -v ON_ERROR_STOP=1 -c 'SELECT 1' >/dev/null 2>&1; then
 echo 'FAIL: invalid password authenticated' >&2; exit 1; fi
call="SELECT citadel_attest_cas_auth_ci.advance('citadel-draft',repeat('a',64),19,repeat('b',64),1,20,repeat('c',64));"
first="$(writer_sql -c "$call")"
[[ "$first" == 'ADVANCED_EVIDENCE_ONLY' ]] || { echo "FAIL: valid CAS: $first" >&2; exit 1; }
replay="$(writer_sql -c "$call")"
[[ "$replay" == 'DENY_REPLAY' ]] || { echo "FAIL: replay: $replay" >&2; exit 1; }
fork="$(writer_sql -c "SELECT citadel_attest_cas_auth_ci.advance('citadel-draft',repeat('a',64),20,repeat('c',64),2,20,repeat('d',64));")"
[[ "$fork" == 'DENY_SEQUENCE_FORK' ]] || { echo "FAIL: fork: $fork" >&2; exit 1; }
stale="$(writer_sql -c "SELECT citadel_attest_cas_auth_ci.advance('citadel-draft',repeat('a',64),19,repeat('b',64),1,21,repeat('d',64));")"
[[ "$stale" == 'DENY_STALE_PREDECESSOR' ]] || { echo "FAIL: stale predecessor: $stale" >&2; exit 1; }
gap="$(writer_sql -c "SELECT citadel_attest_cas_auth_ci.advance('citadel-draft',repeat('a',64),20,repeat('c',64),2,22,repeat('d',64));")"
[[ "$gap" == 'DENY_SEQUENCE_GAP' ]] || { echo "FAIL: gap: $gap" >&2; exit 1; }
unknown="$(writer_sql -c "SELECT citadel_attest_cas_auth_ci.advance('citadel-draft',repeat('f',64),19,repeat('b',64),1,20,repeat('c',64));")"
[[ "$unknown" == 'DENY_UNPINNED_ATTESTOR' ]] || { echo "FAIL: foreign attestor: $unknown" >&2; exit 1; }
writer_sql <<'SQL' >/dev/null
BEGIN;
SELECT citadel_attest_cas_auth_ci.advance(
 'citadel-draft',repeat('a',64),20,repeat('c',64),2,21,repeat('d',64));
ROLLBACK;
SQL
snapshot="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SELECT concat_ws(chr(124),sequence,revision,attestation_sha256,
 (SELECT count(*) FROM citadel_attest_cas_auth_ci.transitions))
 FROM citadel_attest_cas_auth_ci.floor WHERE registry_key='citadel-draft'
 AND attestor_fingerprint=repeat('a',64);
COMMIT;
SQL
)"
[[ "$snapshot" == "20|2|$(printf 'c%.0s' {1..64})|1" ]] ||
 { echo "FAIL: rolled back CAS leaked or history forked: $snapshot" >&2; exit 1; }
echo 'PASS: authenticated EXECUTE-only CAS, denied table rights and escalation, replay, fork, rollback; HOLD'
