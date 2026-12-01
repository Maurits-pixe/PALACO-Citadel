#!/usr/bin/env bash
# Disposable localhost-only PostgreSQL replay ledger for signed issuer capsules.
set -euo pipefail
if [[ "$CITADEL_EPHEMERAL_CI_ONLY" != 1 || "$PGHOST" != 127.0.0.1 ||
 "$PGPORT" != 5432 || "$PGDATABASE" != postgres || "$PGUSER" != postgres ]]; then
 echo 'DENY: isolated localhost PostgreSQL CI only' >&2; exit 64
fi
writer=citadel_capsule_ledger_writer_ci
password="$(openssl rand -hex 24)"
schema=citadel_capsule_ledger_ci
tmp="$(mktemp -d)"
cleanup(){
 psql -X -q -v ON_ERROR_STOP=1 <<'SQL' >/dev/null 2>&1 || true
DROP SCHEMA IF EXISTS citadel_capsule_ledger_ci CASCADE;
DROP ROLE IF EXISTS citadel_capsule_ledger_writer_ci;
DROP ROLE IF EXISTS citadel_capsule_ledger_owner_ci;
SQL
 rm -rf "$tmp"
}
trap cleanup EXIT
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE citadel_capsule_ledger_owner_ci NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE SCHEMA citadel_capsule_ledger_ci AUTHORIZATION citadel_capsule_ledger_owner_ci;
CREATE TABLE citadel_capsule_ledger_ci.receipts(
 capsule_sha256 char(64) PRIMARY KEY,
 issuer_fingerprint char(64) NOT NULL,
 registry_key text NOT NULL,
 next_sequence bigint NOT NULL CHECK(next_sequence>0),
 next_attestation_sha256 char(64) NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE(issuer_fingerprint,registry_key,next_sequence));
ALTER TABLE citadel_capsule_ledger_ci.receipts OWNER TO citadel_capsule_ledger_owner_ci;
CREATE FUNCTION citadel_capsule_ledger_ci.record_once(
 p_capsule text,p_issuer text,p_registry text,p_seq bigint,p_attestation text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE inserted text;
BEGIN
 IF p_capsule IS NULL OR p_capsule !~ '^[a-f0-9]{64}$' OR
    p_issuer IS NULL OR p_issuer !~ '^[a-f0-9]{64}$' OR
    p_registry IS NULL OR p_registry !~ '^[a-z0-9-]{3,80}$' OR
    p_seq IS NULL OR p_seq<1 OR
    p_attestation IS NULL OR p_attestation !~ '^[a-f0-9]{64}$'
 THEN RETURN 'DENY_INVALID'; END IF;
 INSERT INTO citadel_capsule_ledger_ci.receipts
 (capsule_sha256,issuer_fingerprint,registry_key,next_sequence,next_attestation_sha256)
 VALUES(p_capsule,p_issuer,p_registry,p_seq,p_attestation)
 ON CONFLICT DO NOTHING RETURNING capsule_sha256 INTO inserted;
 IF inserted IS NOT NULL THEN RETURN 'RECORDED_EVIDENCE_ONLY'; END IF;
 IF EXISTS(SELECT 1 FROM citadel_capsule_ledger_ci.receipts
  WHERE capsule_sha256=p_capsule)
 THEN RETURN 'DENY_REPLAY'; END IF;
 RETURN 'DENY_SEQUENCE_FORK';
END $fn$;
ALTER FUNCTION citadel_capsule_ledger_ci.record_once(text,text,text,bigint,text)
 OWNER TO citadel_capsule_ledger_owner_ci;
REVOKE ALL ON SCHEMA citadel_capsule_ledger_ci FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA citadel_capsule_ledger_ci FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA citadel_capsule_ledger_ci FROM PUBLIC;
SQL
psql -X -q -v ON_ERROR_STOP=1 -c \
 "CREATE ROLE citadel_capsule_ledger_writer_ci LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '$password';"
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
GRANT USAGE ON SCHEMA citadel_capsule_ledger_ci TO citadel_capsule_ledger_writer_ci;
GRANT EXECUTE ON FUNCTION citadel_capsule_ledger_ci.record_once(text,text,text,bigint,text)
 TO citadel_capsule_ledger_writer_ci;
SQL
writer_sql(){ PGUSER="$writer" PGPASSWORD="$password" psql -X -qAt -v ON_ERROR_STOP=1 "$@"; }
deny_sql(){
 if writer_sql -c "$2" >/dev/null 2>&1; then
  echo "FAIL: writer permitted $1" >&2; exit 1; fi
}
identity="$(writer_sql -c "SELECT session_user||'|'||current_user||'|'||
 CASE WHEN rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication
 THEN 'PRIVILEGED' ELSE 'UNPRIVILEGED' END FROM pg_roles WHERE rolname=current_user")"
[[ "$identity" == "$writer|$writer|UNPRIVILEGED" ]] ||
 { echo "FAIL: unexpected authenticated identity $identity" >&2; exit 1; }
deny_sql SELECT 'SELECT * FROM citadel_capsule_ledger_ci.receipts;'
deny_sql INSERT "INSERT INTO citadel_capsule_ledger_ci.receipts VALUES(repeat('f',64),repeat('a',64),'citadel-draft',1,repeat('b',64));"
deny_sql UPDATE 'UPDATE citadel_capsule_ledger_ci.receipts SET next_sequence=100;'
deny_sql DELETE 'DELETE FROM citadel_capsule_ledger_ci.receipts;'
deny_sql TRUNCATE 'TRUNCATE citadel_capsule_ledger_ci.receipts;'
deny_sql CREATE 'CREATE TABLE citadel_capsule_ledger_ci.forged(x int);'
deny_sql OWNER 'SET ROLE citadel_capsule_ledger_owner_ci;'
deny_sql ADMIN 'SET ROLE postgres;'
deny_sql ALTER "ALTER ROLE $writer SUPERUSER;"
deny_sql AUTH 'SELECT * FROM pg_authid;'
if PGUSER="$writer" PGPASSWORD=bad_password \
 psql -X -qAt -v ON_ERROR_STOP=1 -c 'SELECT 1' >/dev/null 2>&1; then
 echo 'FAIL: wrong password permitted' >&2; exit 1; fi
call="SELECT $schema.record_once(repeat('a',64),repeat('b',64),'citadel-draft',19,repeat('c',64));"
first="$(writer_sql -c "$call")"
[[ "$first" == RECORDED_EVIDENCE_ONLY ]] ||
 { echo "FAIL: first receipt $first" >&2; exit 1; }
replay="$(writer_sql -c "$call")"
[[ "$replay" == DENY_REPLAY ]] ||
 { echo "FAIL: replay $replay" >&2; exit 1; }
fork="$(writer_sql -c "SELECT $schema.record_once(repeat('d',64),repeat('b',64),'citadel-draft',19,repeat('e',64));")"
[[ "$fork" == DENY_SEQUENCE_FORK ]] ||
 { echo "FAIL: fork $fork" >&2; exit 1; }
invalid="$(writer_sql -c "SELECT $schema.record_once('INVALID',repeat('b',64),'citadel-draft',20,repeat('c',64));")"
[[ "$invalid" == DENY_INVALID ]] ||
 { echo "FAIL: invalid digest $invalid" >&2; exit 1; }
writer_sql <<'SQL' >"$tmp/rollback"
BEGIN;
SELECT citadel_capsule_ledger_ci.record_once(
 repeat('f',64),repeat('b',64),'citadel-draft',20,repeat('c',64));
ROLLBACK;
SQL
grep -qx 'RECORDED_EVIDENCE_ONLY' "$tmp/rollback" ||
 { echo 'FAIL: rollback setup' >&2; exit 1; }
retry="$(writer_sql -c "SELECT $schema.record_once(repeat('f',64),repeat('b',64),'citadel-draft',20,repeat('c',64));")"
[[ "$retry" == RECORDED_EVIDENCE_ONLY ]] ||
 { echo "FAIL: rollback retry $retry" >&2; exit 1; }
race="SELECT $schema.record_once(repeat('1',64),repeat('b',64),'citadel-draft',21,repeat('2',64));"
writer_sql -c "$race" >"$tmp/a" &
a=$!
writer_sql -c "$race" >"$tmp/b" &
b=$!
wait "$a"
wait "$b"
records="$(cat "$tmp/a" "$tmp/b" | sort)"
expected="$(printf 'DENY_REPLAY\nRECORDED_EVIDENCE_ONLY')"
[[ "$records" == "$expected" ]] ||
 { echo "FAIL: simultaneous replay $records" >&2; exit 1; }
collision="$(writer_sql -c "SELECT $schema.record_once(repeat('3',64),repeat('b',64),'citadel-draft',21,repeat('4',64));")"
[[ "$collision" == DENY_SEQUENCE_FORK ]] ||
 { echo "FAIL: successor fork $collision" >&2; exit 1; }
snapshot="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SELECT count(*)||'|'||count(DISTINCT capsule_sha256)||'|'||
 count(DISTINCT (issuer_fingerprint,registry_key,next_sequence))
 FROM citadel_capsule_ledger_ci.receipts;
COMMIT;
SQL
)"
[[ "$snapshot" == '3|3|3' ]] ||
 { echo "FAIL: committed readback $snapshot" >&2; exit 1; }
echo 'PASS: PostgreSQL capsule replay ledger, writer ACL, race, fork, rollback; HOLD'
