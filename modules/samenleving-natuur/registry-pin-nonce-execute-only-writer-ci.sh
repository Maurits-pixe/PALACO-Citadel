#!/usr/bin/env bash
# Disposable CI: authenticated least-privilege nonce writer via SECURITY DEFINER.
set -euo pipefail
if [[ "$CITADEL_EPHEMERAL_CI_ONLY" != 1 || "$PGHOST" != 127.0.0.1 ||
 "$PGPORT" != 5432 || "$PGDATABASE" != postgres || "$PGUSER" != postgres ]]; then
 echo 'DENY: isolated localhost PostgreSQL administrator CI only' >&2; exit 64
fi
schema=citadel_nonce_writer_ci
writer=citadel_nonce_writer_ci_login
owner=citadel_nonce_writer_ci_owner
password="$(openssl rand -hex 24)"
tmp="$(mktemp -d)"
holder=''
cleanup(){
 if [[ -n "$holder" ]]; then kill "$holder" 2>/dev/null || true; wait "$holder" 2>/dev/null || true; fi
 psql -X -q -v ON_ERROR_STOP=1 <<'SQL' >/dev/null 2>&1 || true
DROP SCHEMA IF EXISTS citadel_nonce_writer_ci CASCADE;
DROP ROLE IF EXISTS citadel_nonce_writer_ci_login;
DROP ROLE IF EXISTS citadel_nonce_writer_ci_owner;
SQL
 rm -rf "$tmp"
}
trap cleanup EXIT
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE citadel_nonce_writer_ci_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE SCHEMA citadel_nonce_writer_ci AUTHORIZATION citadel_nonce_writer_ci_owner;
CREATE TABLE citadel_nonce_writer_ci.consumed(
 nonce_sha256 char(64) PRIMARY KEY,
 registry_key text NOT NULL,
 checkpoint_sequence bigint NOT NULL CHECK(checkpoint_sequence>0),
 floor_revision bigint NOT NULL CHECK(floor_revision>0),
 floor_roster_sha256 char(64) NOT NULL,
 reader_fingerprint char(64) NOT NULL,
 challenge_digest char(64) NOT NULL,
 transaction_id bigint NOT NULL,
 consumed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE citadel_nonce_writer_ci.consumed OWNER TO citadel_nonce_writer_ci_owner;
CREATE FUNCTION citadel_nonce_writer_ci.consume(
 p_nonce char(64),p_registry text,p_seq bigint,p_revision bigint,
 p_roster char(64),p_reader char(64),p_digest char(64))
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $fn$
DECLARE inserted_nonce char(64);
DECLARE xid bigint;
BEGIN
 IF p_nonce IS NULL OR p_nonce !~ '^[0-9a-f]{64}$' OR
    p_registry IS NULL OR p_registry !~ '^[a-z0-9-]{3,80}$' OR
    p_seq IS NULL OR p_seq<1 OR p_revision IS NULL OR p_revision<1 OR
    p_roster IS NULL OR p_roster !~ '^[0-9a-f]{64}$' OR
    p_reader IS NULL OR p_reader !~ '^[0-9a-f]{64}$' OR
    p_digest IS NULL OR p_digest !~ '^[0-9a-f]{64}$'
 THEN RETURN jsonb_build_object('state','DENY_INVALID_CHALLENGE'); END IF;
 xid:=txid_current();
 INSERT INTO citadel_nonce_writer_ci.consumed(
  nonce_sha256,registry_key,checkpoint_sequence,floor_revision,
  floor_roster_sha256,reader_fingerprint,challenge_digest,transaction_id)
 VALUES(p_nonce,p_registry,p_seq,p_revision,p_roster,p_reader,p_digest,xid)
 ON CONFLICT(nonce_sha256) DO NOTHING
 RETURNING nonce_sha256 INTO inserted_nonce;
 IF inserted_nonce IS NULL THEN
  RETURN jsonb_build_object('state','DENY_NONCE_REPLAY'); END IF;
 RETURN jsonb_build_object('state','CONSUMED_EVIDENCE_ONLY',
  'nonceSha256',inserted_nonce,'transactionId',xid,'readerFingerprint',p_reader,
  'challengeDigest',p_digest);
END $fn$;
ALTER FUNCTION citadel_nonce_writer_ci.consume(
 char(64),text,bigint,bigint,char(64),char(64),char(64))
 OWNER TO citadel_nonce_writer_ci_owner;
REVOKE ALL ON SCHEMA citadel_nonce_writer_ci FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA citadel_nonce_writer_ci FROM PUBLIC;
REVOKE ALL ON FUNCTION citadel_nonce_writer_ci.consume(
 char(64),text,bigint,bigint,char(64),char(64),char(64)) FROM PUBLIC;
SQL
psql -X -q -v ON_ERROR_STOP=1 -c \
 "CREATE ROLE citadel_nonce_writer_ci_login LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '$password';"
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
GRANT USAGE ON SCHEMA citadel_nonce_writer_ci TO citadel_nonce_writer_ci_login;
GRANT EXECUTE ON FUNCTION citadel_nonce_writer_ci.consume(
 char(64),text,bigint,bigint,char(64),char(64),char(64))
 TO citadel_nonce_writer_ci_login;
SQL
writer_sql(){
 env -u PGUSER -u PGPASSWORD PGUSER="$writer" PGPASSWORD="$password" \
  psql -X -qAt -v ON_ERROR_STOP=1 "$@"
}
identity="$(writer_sql -c "SELECT session_user||'|'||current_user||'|'||
 CASE WHEN rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication
 THEN 'PRIVILEGED' ELSE 'UNPRIVILEGED' END FROM pg_roles WHERE rolname=current_user")"
[[ "$identity" == "$writer|$writer|UNPRIVILEGED" ]] ||
 { echo "FAIL: writer login identity $identity" >&2; exit 1; }
deny_sql(){
 local desc="$1" query="$2"
 if writer_sql -c "$query" >/dev/null 2>&1; then
  echo "FAIL: writer was allowed $desc" >&2; exit 1
 fi
}
deny_sql SELECT "SELECT * FROM $schema.consumed;"
deny_sql INSERT "INSERT INTO $schema.consumed VALUES (repeat('f',64),'citadel-draft',1,1,repeat('a',64),repeat('b',64),repeat('c',64),1,clock_timestamp());"
deny_sql UPDATE "UPDATE $schema.consumed SET checkpoint_sequence=9;"
deny_sql DELETE "DELETE FROM $schema.consumed;"
deny_sql TRUNCATE "TRUNCATE $schema.consumed;"
deny_sql CREATE "CREATE TABLE $schema.forgery(x integer);"
deny_sql OWNER "SET ROLE $owner;"
deny_sql ADMIN "SET ROLE postgres;"
deny_sql ALTER "ALTER ROLE $writer SUPERUSER;"
deny_sql SYSTEM_CATALOG "SELECT * FROM pg_authid;"
if env -u PGUSER -u PGPASSWORD PGUSER="$writer" PGPASSWORD=bad_password \
 psql -X -qAt -v ON_ERROR_STOP=1 -c 'SELECT 1' >/dev/null 2>&1; then
 echo 'FAIL: invalid password authenticated writer' >&2; exit 1
fi

call="SELECT $schema.consume(repeat('a',64),'citadel-draft',44,7,repeat('b',64),repeat('c',64),repeat('d',64));"
first="$(writer_sql -c "$call")"
[[ "$first" == *'"state": "CONSUMED_EVIDENCE_ONLY"'* &&
 "$first" == *'"transactionId":'* ]] ||
 { echo "FAIL: first signed-evidence claim not consumed: $first" >&2; exit 1; }
replay="$(writer_sql -c "$call")"
[[ "$replay" == *'"state": "DENY_NONCE_REPLAY"'* ]] ||
 { echo "FAIL: authenticated writer accepted replay: $replay" >&2; exit 1; }
different="$(writer_sql -c \
 "SELECT $schema.consume(repeat('a',64),'other-registry',44,7,repeat('b',64),repeat('c',64),repeat('d',64));")"
[[ "$different" == *'"state": "DENY_NONCE_REPLAY"'* ]] ||
 { echo "FAIL: cross-registry reuse: $different" >&2; exit 1; }
invalid="$(writer_sql -c \
 "SELECT $schema.consume(repeat('g',64),'citadel-draft',44,7,repeat('b',64),repeat('c',64),repeat('d',64));")"
[[ "$invalid" == *'"state": "DENY_INVALID_CHALLENGE"'* ]] ||
 { echo "FAIL: malformed challenge was not rejected: $invalid" >&2; exit 1; }
# A failed or rolled-back caller transaction must never claim a durable receipt.
writer_sql <<'SQL' >"$tmp/rollback.log"
BEGIN;
SELECT citadel_nonce_writer_ci.consume(
 repeat('e',64),'citadel-draft',44,7,repeat('b',64),repeat('c',64),repeat('d',64));
ROLLBACK;
SQL
rolled="$(psql -X -qAt -v ON_ERROR_STOP=1 -c \
 "SELECT count(*) FROM $schema.consumed WHERE nonce_sha256=repeat('e',64);")"
[[ "$rolled" == 0 ]] || { echo 'FAIL: rolled-back receipt persisted' >&2; exit 1; }
after="$(writer_sql -c \
 "SELECT $schema.consume(repeat('e',64),'citadel-draft',44,7,repeat('b',64),repeat('c',64),repeat('d',64));")"
[[ "$after" == *'"state": "CONSUMED_EVIDENCE_ONLY"'* ]] ||
 { echo 'FAIL: retry after rollback not possible' >&2; exit 1; }
# A separate administrator read-only transaction confirms receipt fields
# after commit; the app writer cannot SELECT them directly.
readback="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SELECT count(*)||'|'||
 count(*) FILTER (WHERE nonce_sha256=repeat('a',64)
 AND registry_key='citadel-draft' AND checkpoint_sequence=44
 AND floor_revision=7 AND floor_roster_sha256=repeat('b',64)
 AND reader_fingerprint=repeat('c',64) AND challenge_digest=repeat('d',64)
 AND transaction_id>0)||'|'||
 count(*) FILTER (WHERE nonce_sha256=repeat('e',64) AND transaction_id>0)
 FROM citadel_nonce_writer_ci.consumed;
COMMIT;
SQL
)"
[[ "$readback" == '2|1|1' ]] ||
 { echo "FAIL: receipt readback mismatch $readback" >&2; exit 1; }
echo 'PASS: authenticated EXECUTE-only writer, SECURITY DEFINER, no direct DML, replay denial, rollback and committed receipt evidence; HOLD'
