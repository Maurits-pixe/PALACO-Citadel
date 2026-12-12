#!/usr/bin/env bash
# CI-only: independent LOGIN issuer and EXECUTE-only writer, server-side MAC gate.
set -euo pipefail
if [[ "$CITADEL_EPHEMERAL_CI_ONLY" != 1 || "$PGHOST" != 127.0.0.1 ||
 "$PGPORT" != 5432 || "$PGDATABASE" != postgres || "$PGUSER" != postgres ]]; then
 echo 'DENY: disposable PostgreSQL administrator CI only' >&2; exit 64
fi
issuer_password="$(openssl rand -hex 24)"
writer_password="$(openssl rand -hex 24)"
cleanup(){
 psql -X -q -v ON_ERROR_STOP=1 <<'SQL' >/dev/null 2>&1 || true
DROP SCHEMA IF EXISTS citadel_mac_consumption_ci CASCADE;
DROP ROLE IF EXISTS citadel_mac_writer_ci;
DROP ROLE IF EXISTS citadel_mac_issuer_ci;
DROP ROLE IF EXISTS citadel_mac_owner_ci;
SQL
}
trap cleanup EXIT
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;
CREATE ROLE citadel_mac_owner_ci NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE SCHEMA citadel_mac_consumption_ci AUTHORIZATION citadel_mac_owner_ci;
CREATE TABLE citadel_mac_consumption_ci.secret(
 key_id integer PRIMARY KEY CHECK(key_id=1), secret_hex text NOT NULL);
INSERT INTO citadel_mac_consumption_ci.secret(key_id,secret_hex)
 VALUES(1,encode(public.gen_random_bytes(32),'hex'));
ALTER TABLE citadel_mac_consumption_ci.secret OWNER TO citadel_mac_owner_ci;
CREATE TABLE citadel_mac_consumption_ci.consumed(
 nonce_sha256 char(64) PRIMARY KEY,
 registry_key text NOT NULL,
 checkpoint_sequence bigint NOT NULL,
 floor_revision bigint NOT NULL,
 roster_sha256 char(64) NOT NULL,
 reader_fingerprint char(64) NOT NULL,
 challenge_digest char(64) NOT NULL,
 transaction_id bigint NOT NULL);
ALTER TABLE citadel_mac_consumption_ci.consumed OWNER TO citadel_mac_owner_ci;
-- Only canonical, bounded fields enter the domain-separated authenticated payload.
CREATE FUNCTION citadel_mac_consumption_ci.payload(
 p_nonce text,p_registry text,p_seq bigint,p_rev bigint,
 p_roster text,p_reader text,p_digest text) RETURNS text
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $fn$
 SELECT 'PALACO-CITADEL-MAC-NONCE-CONSUME-CI-V1|'||
  p_nonce||'|'||length(p_registry)::text||':'||p_registry||'|'||
  p_seq::text||'|'||p_rev::text||'|'||p_roster||'|'||
  p_reader||'|'||p_digest
 $fn$;
ALTER FUNCTION citadel_mac_consumption_ci.payload(
 text,text,bigint,bigint,text,text,text) OWNER TO citadel_mac_owner_ci;
CREATE FUNCTION citadel_mac_consumption_ci.valid_input(
 p_nonce text,p_registry text,p_seq bigint,p_rev bigint,
 p_roster text,p_reader text,p_digest text) RETURNS boolean
 LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $fn$
 SELECT coalesce(p_nonce ~ '^[0-9a-f]{64}$',false) AND
  coalesce(p_registry ~ '^[a-z0-9-]{3,80}$',false) AND
  coalesce(p_seq>0,false) AND coalesce(p_rev>0,false) AND
  coalesce(p_roster ~ '^[0-9a-f]{64}$',false) AND
  coalesce(p_reader ~ '^[0-9a-f]{64}$',false) AND
  coalesce(p_digest ~ '^[0-9a-f]{64}$',false)
 $fn$;
ALTER FUNCTION citadel_mac_consumption_ci.valid_input(
 text,text,bigint,bigint,text,text,text) OWNER TO citadel_mac_owner_ci;
-- The issuer may generate one proof but cannot consume a nonce.
CREATE FUNCTION citadel_mac_consumption_ci.issue(
 p_nonce text,p_registry text,p_seq bigint,p_rev bigint,
 p_roster text,p_reader text,p_digest text) RETURNS text
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE secret text;
 BEGIN
  IF NOT citadel_mac_consumption_ci.valid_input(
   p_nonce,p_registry,p_seq,p_rev,p_roster,p_reader,p_digest)
  THEN RETURN NULL; END IF;
  SELECT secret_hex INTO STRICT secret FROM citadel_mac_consumption_ci.secret WHERE key_id=1;
  RETURN encode(public.hmac(convert_to(
   citadel_mac_consumption_ci.payload(
    p_nonce,p_registry,p_seq,p_rev,p_roster,p_reader,p_digest),'UTF8'),
    decode(secret,'hex'),'sha256'),'hex');
 END $fn$;
ALTER FUNCTION citadel_mac_consumption_ci.issue(
 text,text,bigint,bigint,text,text,text) OWNER TO citadel_mac_owner_ci;
-- Writer cannot generate MACs. Only valid issuer-provisioned MACs
-- may reach the atomic INSERT; nonce uniqueness remains global.
CREATE FUNCTION citadel_mac_consumption_ci.consume(
 p_nonce text,p_registry text,p_seq bigint,p_rev bigint,
 p_roster text,p_reader text,p_digest text,p_mac text) RETURNS jsonb
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE secret text;
 DECLARE expected_mac text;
 DECLARE inserted text;
 DECLARE tx bigint;
 BEGIN
  IF NOT citadel_mac_consumption_ci.valid_input(
   p_nonce,p_registry,p_seq,p_rev,p_roster,p_reader,p_digest) OR
   p_mac IS NULL OR p_mac !~ '^[0-9a-f]{64}$'
  THEN RETURN jsonb_build_object('state','DENY_INVALID'); END IF;
  SELECT secret_hex INTO STRICT secret FROM citadel_mac_consumption_ci.secret WHERE key_id=1;
  expected_mac:=encode(public.hmac(convert_to(
   citadel_mac_consumption_ci.payload(
    p_nonce,p_registry,p_seq,p_rev,p_roster,p_reader,p_digest),'UTF8'),
    decode(secret,'hex'),'sha256'),'hex');
  IF expected_mac<>p_mac THEN
   RETURN jsonb_build_object('state','DENY_MAC_MISMATCH'); END IF;
  tx:=txid_current();
  INSERT INTO citadel_mac_consumption_ci.consumed VALUES(
   p_nonce,p_registry,p_seq,p_rev,p_roster,p_reader,p_digest,tx)
   ON CONFLICT(nonce_sha256) DO NOTHING RETURNING nonce_sha256 INTO inserted;
  IF inserted IS NULL THEN
   RETURN jsonb_build_object('state','DENY_NONCE_REPLAY'); END IF;
  RETURN jsonb_build_object('state','CONSUMED_EVIDENCE_ONLY',
   'nonceSha256',inserted,'transactionId',tx,'challengeDigest',p_digest);
 END $fn$;
ALTER FUNCTION citadel_mac_consumption_ci.consume(
 text,text,bigint,bigint,text,text,text,text) OWNER TO citadel_mac_owner_ci;
REVOKE ALL ON SCHEMA citadel_mac_consumption_ci FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA citadel_mac_consumption_ci FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA citadel_mac_consumption_ci FROM PUBLIC;
SQL
psql -X -q -v ON_ERROR_STOP=1 -c \
 "CREATE ROLE citadel_mac_writer_ci LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '$writer_password';"
psql -X -q -v ON_ERROR_STOP=1 -c \
 "CREATE ROLE citadel_mac_issuer_ci LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '$issuer_password';"
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
GRANT USAGE ON SCHEMA citadel_mac_consumption_ci TO citadel_mac_writer_ci,citadel_mac_issuer_ci;
GRANT EXECUTE ON FUNCTION citadel_mac_consumption_ci.issue(
 text,text,bigint,bigint,text,text,text) TO citadel_mac_issuer_ci;
GRANT EXECUTE ON FUNCTION citadel_mac_consumption_ci.consume(
 text,text,bigint,bigint,text,text,text,text) TO citadel_mac_writer_ci;
SQL
writer_sql(){
 PGUSER=citadel_mac_writer_ci PGPASSWORD="$writer_password" psql -X -qAt -v ON_ERROR_STOP=1 "$@"
}
issuer_sql(){
 PGUSER=citadel_mac_issuer_ci PGPASSWORD="$issuer_password" psql -X -qAt -v ON_ERROR_STOP=1 "$@"
}
denied(){
 local what="$1" sql="$2" identity="$3"
 if [[ "$identity" == writer ]]; then
  if writer_sql -c "$sql" >/dev/null 2>&1; then
   echo "FAIL: writer permitted $what" >&2; exit 1; fi
 else
  if issuer_sql -c "$sql" >/dev/null 2>&1; then
   echo "FAIL: issuer permitted $what" >&2; exit 1; fi
 fi
}
denied 'direct secret SELECT' 'SELECT * FROM citadel_mac_consumption_ci.secret;' writer
denied 'direct nonce SELECT' 'SELECT * FROM citadel_mac_consumption_ci.consumed;' writer
denied 'direct nonce INSERT' "INSERT INTO citadel_mac_consumption_ci.consumed VALUES (repeat('f',64),'citadel-draft',1,1,repeat('a',64),repeat('b',64),repeat('c',64),1);" writer
denied 'issuer signing function' "SELECT citadel_mac_consumption_ci.issue(repeat('a',64),'citadel-draft',44,7,repeat('b',64),repeat('c',64),repeat('d',64));" writer
denied 'issuer nonce consumer' "SELECT citadel_mac_consumption_ci.consume(repeat('a',64),'citadel-draft',44,7,repeat('b',64),repeat('c',64),repeat('d',64),repeat('e',64));" issuer
denied 'issuer secret table' 'SELECT * FROM citadel_mac_consumption_ci.secret;' issuer
denied 'writer becoming owner' 'SET ROLE citadel_mac_owner_ci;' writer
denied 'writer privilege escalation' 'ALTER ROLE citadel_mac_writer_ci SUPERUSER;' writer
denied 'writer DDL' 'CREATE TABLE citadel_mac_consumption_ci.forgery(x integer);' writer
if PGUSER=citadel_mac_writer_ci PGPASSWORD=bad_password \
 psql -X -qAt -v ON_ERROR_STOP=1 -c 'SELECT 1' >/dev/null 2>&1; then
 echo 'FAIL: writer bad password authenticated' >&2; exit 1
fi

args="repeat('a',64),'citadel-draft',44,7,repeat('b',64),repeat('c',64),repeat('d',64)"
token="$(issuer_sql -c "SELECT citadel_mac_consumption_ci.issue($args);")"
[[ "$token" =~ ^[0-9a-f]{64}$ ]] || { echo 'FAIL: issuer proof absent' >&2; exit 1; }
consume(){
 writer_sql -c "SELECT citadel_mac_consumption_ci.consume($1,'$2');"
}
forgery="$(consume "$args" "$(printf '0%.0s' {1..64})")"
[[ "$forgery" == *'"state": "DENY_MAC_MISMATCH"'* ]] ||
 { echo "FAIL: fabricated MAC accepted: $forgery" >&2; exit 1; }
changed="repeat('a',64),'other-registry',44,7,repeat('b',64),repeat('c',64),repeat('d',64)"
mismatch="$(consume "$changed" "$token")"
[[ "$mismatch" == *'"state": "DENY_MAC_MISMATCH"'* ]] ||
 { echo "FAIL: altered registry accepted: $mismatch" >&2; exit 1; }
first="$(consume "$args" "$token")"
[[ "$first" == *'"state": "CONSUMED_EVIDENCE_ONLY"'* &&
 "$first" == *'"transactionId":'* ]] ||
 { echo "FAIL: first valid proof rejected: $first" >&2; exit 1; }
again="$(consume "$args" "$token")"
[[ "$again" == *'"state": "DENY_NONCE_REPLAY"'* ]] ||
 { echo "FAIL: replay accepted: $again" >&2; exit 1; }

# A separately committed, read-only admin session checks the durable fixture.
observed="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SELECT count(*)||'|'||
 count(*) FILTER(WHERE nonce_sha256=repeat('a',64)
 AND registry_key='citadel-draft' AND checkpoint_sequence=44
 AND floor_revision=7 AND roster_sha256=repeat('b',64)
 AND reader_fingerprint=repeat('c',64) AND challenge_digest=repeat('d',64)
 AND transaction_id>0)
 FROM citadel_mac_consumption_ci.consumed;
COMMIT;
SQL
)"
[[ "$observed" == '1|1' ]] ||
 { echo "FAIL: committed MAC-consumed row disagrees: $observed" >&2; exit 1; }
echo 'PASS: issuer-only MAC, writer-only consume, tamper/replay denial, committed readback; authorization DENY'
