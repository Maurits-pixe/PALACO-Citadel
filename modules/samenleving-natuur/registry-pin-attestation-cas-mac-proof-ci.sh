#!/usr/bin/env bash
# CI-only: issuer-authenticated MAC proof required by limited CAS writer.
set -euo pipefail
if [[ "$CITADEL_EPHEMERAL_CI_ONLY" != 1 || "$PGHOST" != 127.0.0.1 ||
 "$PGPORT" != 5432 || "$PGDATABASE" != postgres || "$PGUSER" != postgres ]]; then
 echo 'DENY: isolated localhost PostgreSQL CI only' >&2; exit 64
fi
issuer_pass="$(openssl rand -hex 24)"
writer_pass="$(openssl rand -hex 24)"
cleanup(){
 psql -X -q -v ON_ERROR_STOP=1 <<'SQL' >/dev/null 2>&1 || true
DROP SCHEMA IF EXISTS citadel_attest_cas_proof_ci CASCADE;
DROP ROLE IF EXISTS citadel_attest_cas_proof_writer_ci;
DROP ROLE IF EXISTS citadel_attest_cas_proof_issuer_ci;
DROP ROLE IF EXISTS citadel_attest_cas_proof_owner_ci;
SQL
}
trap cleanup EXIT
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;
CREATE ROLE citadel_attest_cas_proof_owner_ci NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE SCHEMA citadel_attest_cas_proof_ci AUTHORIZATION citadel_attest_cas_proof_owner_ci;
CREATE TABLE citadel_attest_cas_proof_ci.secret(
 key_id integer PRIMARY KEY CHECK(key_id=1), secret_hex text NOT NULL);
INSERT INTO citadel_attest_cas_proof_ci.secret VALUES(1,encode(public.gen_random_bytes(32),'hex'));
CREATE TABLE citadel_attest_cas_proof_ci.floor(
 registry_key text NOT NULL,attestor_fingerprint char(64) NOT NULL,
 sequence bigint NOT NULL CHECK(sequence>0),
 attestation_sha256 char(64) NOT NULL,revision bigint NOT NULL CHECK(revision>0),
 PRIMARY KEY(registry_key,attestor_fingerprint));
CREATE TABLE citadel_attest_cas_proof_ci.transitions(
 registry_key text NOT NULL,attestor_fingerprint char(64) NOT NULL,
 revision bigint NOT NULL,prior_sequence bigint NOT NULL,next_sequence bigint NOT NULL,
 prior_attestation_sha256 char(64) NOT NULL,next_attestation_sha256 char(64) NOT NULL,
 PRIMARY KEY(registry_key,attestor_fingerprint,revision));
INSERT INTO citadel_attest_cas_proof_ci.floor VALUES('citadel-draft',repeat('a',64),19,repeat('b',64),1);
ALTER TABLE citadel_attest_cas_proof_ci.secret OWNER TO citadel_attest_cas_proof_owner_ci;
ALTER TABLE citadel_attest_cas_proof_ci.floor OWNER TO citadel_attest_cas_proof_owner_ci;
ALTER TABLE citadel_attest_cas_proof_ci.transitions OWNER TO citadel_attest_cas_proof_owner_ci;
CREATE FUNCTION citadel_attest_cas_proof_ci.valid(
 registry text,attestor text,prior_seq bigint,prior_hash text,prior_rev bigint,
 next_seq bigint,next_hash text) RETURNS boolean LANGUAGE sql IMMUTABLE
 SET search_path=pg_catalog,pg_temp AS $fn$
 SELECT coalesce(registry ~ '^[a-z0-9-]{3,80}$',false) AND
  coalesce(attestor ~ '^[0-9a-f]{64}$',false) AND
  coalesce(prior_seq>0,false) AND
  coalesce(prior_hash ~ '^[0-9a-f]{64}$',false) AND
  coalesce(prior_rev>0,false) AND coalesce(next_seq>0,false) AND
  coalesce(next_hash ~ '^[0-9a-f]{64}$',false)
 $fn$;
CREATE FUNCTION citadel_attest_cas_proof_ci.payload(
 registry text,attestor text,prior_seq bigint,prior_hash text,prior_rev bigint,
 next_seq bigint,next_hash text) RETURNS text LANGUAGE sql IMMUTABLE
 SET search_path=pg_catalog,pg_temp AS $fn$
 SELECT 'PALACO-CITADEL-ATTEST-CAS-MAC-CI-V1|'||
  length(registry)::text||':'||registry||'|'||
  attestor||'|'||prior_seq::text||'|'||prior_hash||'|'||
  prior_rev::text||'|'||next_seq::text||'|'||next_hash
 $fn$;
CREATE FUNCTION citadel_attest_cas_proof_ci.issue(
 registry text,attestor text,prior_seq bigint,prior_hash text,prior_rev bigint,
 next_seq bigint,next_hash text) RETURNS text
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE secret text;
 BEGIN
 IF NOT citadel_attest_cas_proof_ci.valid(
  registry,attestor,prior_seq,prior_hash,prior_rev,next_seq,next_hash)
 THEN RETURN NULL; END IF;
 SELECT secret_hex INTO STRICT secret FROM citadel_attest_cas_proof_ci.secret WHERE key_id=1;
 RETURN encode(public.hmac(convert_to(citadel_attest_cas_proof_ci.payload(
  registry,attestor,prior_seq,prior_hash,prior_rev,next_seq,next_hash),'UTF8'),
  decode(secret,'hex'),'sha256'),'hex');
 END $fn$;
CREATE FUNCTION citadel_attest_cas_proof_ci.advance(
 registry text,attestor text,prior_seq bigint,prior_hash text,prior_rev bigint,
 next_seq bigint,next_hash text,proof_mac text) RETURNS text
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
 DECLARE secret text;
 DECLARE expected_mac text;
 DECLARE old_row citadel_attest_cas_proof_ci.floor%ROWTYPE;
 BEGIN
 IF NOT citadel_attest_cas_proof_ci.valid(
  registry,attestor,prior_seq,prior_hash,prior_rev,next_seq,next_hash) OR
  proof_mac IS NULL OR proof_mac !~ '^[0-9a-f]{64}$'
 THEN RETURN 'DENY_INVALID'; END IF;
 SELECT secret_hex INTO STRICT secret FROM citadel_attest_cas_proof_ci.secret WHERE key_id=1;
 expected_mac:=encode(public.hmac(convert_to(citadel_attest_cas_proof_ci.payload(
  registry,attestor,prior_seq,prior_hash,prior_rev,next_seq,next_hash),'UTF8'),
  decode(secret,'hex'),'sha256'),'hex');
 IF expected_mac<>proof_mac THEN RETURN 'DENY_MAC_MISMATCH'; END IF;
 SELECT * INTO old_row FROM citadel_attest_cas_proof_ci.floor
 WHERE registry_key=registry AND attestor_fingerprint=attestor FOR UPDATE;
 IF NOT FOUND THEN RETURN 'DENY_UNPINNED_ATTESTOR'; END IF;
 IF next_seq<old_row.sequence THEN RETURN 'DENY_SEQUENCE_ROLLBACK'; END IF;
 IF next_seq=old_row.sequence THEN
  IF next_hash=old_row.attestation_sha256 THEN RETURN 'DENY_REPLAY'; END IF;
  RETURN 'DENY_SEQUENCE_FORK'; END IF;
 IF prior_seq<>old_row.sequence OR prior_hash<>old_row.attestation_sha256 OR
  prior_rev<>old_row.revision THEN RETURN 'DENY_STALE_PREDECESSOR'; END IF;
 IF next_seq<>old_row.sequence+1 THEN RETURN 'DENY_SEQUENCE_GAP'; END IF;
 UPDATE citadel_attest_cas_proof_ci.floor SET sequence=next_seq,
  attestation_sha256=next_hash,revision=old_row.revision+1
 WHERE registry_key=registry AND attestor_fingerprint=attestor;
 INSERT INTO citadel_attest_cas_proof_ci.transitions VALUES(
  registry,attestor,old_row.revision+1,old_row.sequence,next_seq,
  old_row.attestation_sha256,next_hash);
 RETURN 'ADVANCED_EVIDENCE_ONLY';
 END $fn$;
ALTER FUNCTION citadel_attest_cas_proof_ci.valid(text,text,bigint,text,bigint,bigint,text)
 OWNER TO citadel_attest_cas_proof_owner_ci;
ALTER FUNCTION citadel_attest_cas_proof_ci.payload(text,text,bigint,text,bigint,bigint,text)
 OWNER TO citadel_attest_cas_proof_owner_ci;
ALTER FUNCTION citadel_attest_cas_proof_ci.issue(text,text,bigint,text,bigint,bigint,text)
 OWNER TO citadel_attest_cas_proof_owner_ci;
ALTER FUNCTION citadel_attest_cas_proof_ci.advance(text,text,bigint,text,bigint,bigint,text,text)
 OWNER TO citadel_attest_cas_proof_owner_ci;
REVOKE ALL ON SCHEMA citadel_attest_cas_proof_ci FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA citadel_attest_cas_proof_ci FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA citadel_attest_cas_proof_ci FROM PUBLIC;
SQL
psql -X -q -v ON_ERROR_STOP=1 -c \
 "CREATE ROLE citadel_attest_cas_proof_issuer_ci LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '$issuer_pass';"
psql -X -q -v ON_ERROR_STOP=1 -c \
 "CREATE ROLE citadel_attest_cas_proof_writer_ci LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '$writer_pass';"
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
GRANT USAGE ON SCHEMA citadel_attest_cas_proof_ci TO
 citadel_attest_cas_proof_issuer_ci,citadel_attest_cas_proof_writer_ci;
GRANT EXECUTE ON FUNCTION citadel_attest_cas_proof_ci.issue(
 text,text,bigint,text,bigint,bigint,text) TO citadel_attest_cas_proof_issuer_ci;
GRANT EXECUTE ON FUNCTION citadel_attest_cas_proof_ci.advance(
 text,text,bigint,text,bigint,bigint,text,text) TO citadel_attest_cas_proof_writer_ci;
SQL
issuer_sql(){ PGUSER=citadel_attest_cas_proof_issuer_ci PGPASSWORD="$issuer_pass" psql -X -qAt -v ON_ERROR_STOP=1 "$@"; }
writer_sql(){ PGUSER=citadel_attest_cas_proof_writer_ci PGPASSWORD="$writer_pass" psql -X -qAt -v ON_ERROR_STOP=1 "$@"; }
deny_sql(){
 if [[ "$1" == writer ]]; then
  if writer_sql -c "$2" >/dev/null 2>&1; then echo "FAIL: writer permitted $3" >&2; exit 1; fi
 else
  if issuer_sql -c "$2" >/dev/null 2>&1; then echo "FAIL: issuer permitted $3" >&2; exit 1; fi
 fi
}
deny_sql writer 'SELECT * FROM citadel_attest_cas_proof_ci.secret;' secret_read
deny_sql writer 'SELECT * FROM citadel_attest_cas_proof_ci.floor;' floor_read
deny_sql writer "SELECT citadel_attest_cas_proof_ci.issue('citadel-draft',repeat('a',64),19,repeat('b',64),1,20,repeat('c',64));" proof_mint
deny_sql writer 'UPDATE citadel_attest_cas_proof_ci.floor SET sequence=99;' floor_update
deny_sql writer 'DELETE FROM citadel_attest_cas_proof_ci.transitions;' transition_rewrite
deny_sql issuer 'SELECT * FROM citadel_attest_cas_proof_ci.secret;' secret_read
deny_sql issuer 'SELECT * FROM citadel_attest_cas_proof_ci.floor;' floor_read
deny_sql issuer "SELECT citadel_attest_cas_proof_ci.advance('citadel-draft',repeat('a',64),19,repeat('b',64),1,20,repeat('c',64),repeat('d',64));" floor_advance
deny_sql writer 'SET ROLE citadel_attest_cas_proof_owner_ci;' owner_escalation
deny_sql writer 'ALTER ROLE citadel_attest_cas_proof_writer_ci SUPERUSER;' admin_escalation
args="'citadel-draft',repeat('a',64),19,repeat('b',64),1,20,repeat('c',64)"
token="$(issuer_sql -c "SELECT citadel_attest_cas_proof_ci.issue($args);")"
[[ "$token" =~ ^[0-9a-f]{64}$ ]] || { echo 'FAIL: issuer proof malformed' >&2; exit 1; }
forged="$(writer_sql -c "SELECT citadel_attest_cas_proof_ci.advance($args,repeat('d',64));")"
[[ "$forged" == DENY_MAC_MISMATCH ]] || { echo "FAIL: forged proof $forged" >&2; exit 1; }
changed="$(writer_sql -c "SELECT citadel_attest_cas_proof_ci.advance('citadel-draft',repeat('a',64),19,repeat('b',64),1,20,repeat('e',64),'$token');")"
[[ "$changed" == DENY_MAC_MISMATCH ]] || { echo "FAIL: changed digest $changed" >&2; exit 1; }
first="$(writer_sql -c "SELECT citadel_attest_cas_proof_ci.advance($args,'$token');")"
[[ "$first" == ADVANCED_EVIDENCE_ONLY ]] || { echo "FAIL: first update $first" >&2; exit 1; }
replay="$(writer_sql -c "SELECT citadel_attest_cas_proof_ci.advance($args,'$token');")"
[[ "$replay" == DENY_REPLAY ]] || { echo "FAIL: replay $replay" >&2; exit 1; }
fork_args="'citadel-draft',repeat('a',64),20,repeat('c',64),2,20,repeat('e',64)"
fork_token="$(issuer_sql -c "SELECT citadel_attest_cas_proof_ci.issue($fork_args);")"
fork="$(writer_sql -c "SELECT citadel_attest_cas_proof_ci.advance($fork_args,'$fork_token');")"
[[ "$fork" == DENY_SEQUENCE_FORK ]] || { echo "FAIL: fork $fork" >&2; exit 1; }
snapshot="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SELECT concat_ws(chr(124),sequence,revision,attestation_sha256,
 (SELECT count(*) FROM citadel_attest_cas_proof_ci.transitions))
 FROM citadel_attest_cas_proof_ci.floor
 WHERE registry_key='citadel-draft' AND attestor_fingerprint=repeat('a',64);
COMMIT;
SQL
)"
[[ "$snapshot" == "20|2|$(printf 'c%.0s' {1..64})|1" ]] ||
 { echo "FAIL: unexpected committed floor $snapshot" >&2; exit 1; }
echo 'PASS: issuer-only MAC; authenticated writer-only CAS; forged proof, changed hash, replay and fork denied; HOLD'
