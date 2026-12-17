#!/usr/bin/env bash
# Disposable CI-only: isolated checkpoint proof issuer and authenticated CAS writer.
set -euo pipefail
if [[ "$CITADEL_EPHEMERAL_CI_ONLY" != 1 || "$PGHOST" != 127.0.0.1 ||
 "$PGPORT" != 5432 || "$PGDATABASE" != postgres || "$PGUSER" != postgres ]]; then
 echo 'DENY: isolated localhost PostgreSQL CI only' >&2; exit 64
fi
issuer_pass="$(openssl rand -hex 24)"
writer_pass="$(openssl rand -hex 24)"
cleanup(){
 psql -X -q -v ON_ERROR_STOP=1 <<'SQL' >/dev/null 2>&1 || true
DROP SCHEMA IF EXISTS citadel_gov_mac_ci CASCADE;
DROP ROLE IF EXISTS citadel_gov_mac_writer_ci;
DROP ROLE IF EXISTS citadel_gov_mac_issuer_ci;
DROP ROLE IF EXISTS citadel_gov_mac_owner_ci;
SQL
}
trap cleanup EXIT
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;
CREATE ROLE citadel_gov_mac_owner_ci NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE SCHEMA citadel_gov_mac_ci AUTHORIZATION citadel_gov_mac_owner_ci;
CREATE TABLE citadel_gov_mac_ci.secret (id integer PRIMARY KEY,hmac_hex char(64) NOT NULL);
CREATE TABLE citadel_gov_mac_ci.floor(
 issuer_id text PRIMARY KEY, governance_fp char(64) NOT NULL,
 seq bigint NOT NULL, digest char(64) NOT NULL,
 issuer_fp char(64) NOT NULL,key_version bigint NOT NULL,revoked boolean NOT NULL);
CREATE TABLE citadel_gov_mac_ci.history(
 issuer_id text NOT NULL, seq bigint NOT NULL,digest char(64) NOT NULL,
 PRIMARY KEY(issuer_id,seq));
INSERT INTO citadel_gov_mac_ci.secret VALUES(1,encode(public.gen_random_bytes(32),'hex'));
INSERT INTO citadel_gov_mac_ci.floor
 VALUES('issuer-east',repeat('a',64),8,repeat('b',64),repeat('c',64),2,false);
ALTER TABLE citadel_gov_mac_ci.secret OWNER TO citadel_gov_mac_owner_ci;
ALTER TABLE citadel_gov_mac_ci.floor OWNER TO citadel_gov_mac_owner_ci;
ALTER TABLE citadel_gov_mac_ci.history OWNER TO citadel_gov_mac_owner_ci;
CREATE FUNCTION citadel_gov_mac_ci.valid(
 issuer text,gov text,old_seq bigint,old_hash text,
 new_seq bigint,new_hash text,new_fp text,new_version bigint,new_revoked boolean)
RETURNS boolean LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT coalesce(issuer ~ '^[a-z0-9-]{3,80}$',false) AND
 coalesce(gov ~ '^[a-f0-9]{64}$',false) AND
 coalesce(old_seq>0,false) AND coalesce(old_hash ~ '^[a-f0-9]{64}$',false) AND
 coalesce(new_seq>0,false) AND coalesce(new_hash ~ '^[a-f0-9]{64}$',false) AND
 coalesce(new_fp ~ '^[a-f0-9]{64}$',false) AND
 coalesce(new_version>0,false) AND new_revoked IS NOT NULL
 $f$;
CREATE FUNCTION citadel_gov_mac_ci.payload(
 issuer text,gov text,old_seq bigint,old_hash text,
 new_seq bigint,new_hash text,new_fp text,new_version bigint,new_revoked boolean)
RETURNS text LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $f$
 SELECT 'PALACO-CITADEL-GOV-CAS-PROOF-CI-V1|'||
 length(issuer)::text||':'||issuer||'|'||gov||'|'||
 old_seq::text||'|'||old_hash||'|'||new_seq::text||'|'||
 new_hash||'|'||new_fp||'|'||new_version::text||'|'||
 (CASE WHEN new_revoked THEN '1' ELSE '0' END)
 $f$;
CREATE FUNCTION citadel_gov_mac_ci.issue(
 issuer text,gov text,old_seq bigint,old_hash text,
 new_seq bigint,new_hash text,new_fp text,new_version bigint,new_revoked boolean)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE secret text;
BEGIN
 IF NOT citadel_gov_mac_ci.valid(issuer,gov,old_seq,old_hash,new_seq,new_hash,
 new_fp,new_version,new_revoked) THEN RETURN NULL; END IF;
 SELECT hmac_hex INTO STRICT secret FROM citadel_gov_mac_ci.secret WHERE id=1;
 RETURN encode(public.hmac(convert_to(citadel_gov_mac_ci.payload(
 issuer,gov,old_seq,old_hash,new_seq,new_hash,new_fp,new_version,new_revoked),
 'UTF8'),decode(secret,'hex'),'sha256'),'hex');
END $f$;
CREATE FUNCTION citadel_gov_mac_ci.advance(
 p_issuer text,p_gov text,p_old_seq bigint,p_old_hash text,
 p_new_seq bigint,p_new_hash text,p_new_fp text,p_version bigint,
 p_revoked boolean,p_proof text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $f$
DECLARE secret text;
DECLARE expected text;
DECLARE old_row citadel_gov_mac_ci.floor%ROWTYPE;
BEGIN
 IF NOT citadel_gov_mac_ci.valid(p_issuer,p_gov,p_old_seq,p_old_hash,p_new_seq,
 p_new_hash,p_new_fp,p_version,p_revoked) OR
 p_proof IS NULL OR p_proof !~ '^[a-f0-9]{64}$'
 THEN RETURN 'DENY_INVALID'; END IF;
 SELECT hmac_hex INTO STRICT secret FROM citadel_gov_mac_ci.secret WHERE id=1;
 expected:=encode(public.hmac(convert_to(citadel_gov_mac_ci.payload(
 p_issuer,p_gov,p_old_seq,p_old_hash,p_new_seq,p_new_hash,p_new_fp,p_version,p_revoked),
 'UTF8'),decode(secret,'hex'),'sha256'),'hex');
 IF expected<>p_proof THEN RETURN 'DENY_INVALID_PROOF'; END IF;
 SELECT * INTO old_row FROM citadel_gov_mac_ci.floor
 WHERE issuer_id=p_issuer FOR UPDATE;
 IF NOT FOUND THEN RETURN 'DENY_UNPINNED'; END IF;
 IF old_row.revoked THEN RETURN 'DENY_REVOKED_PERMANENT'; END IF;
 IF old_row.governance_fp<>p_gov THEN RETURN 'DENY_GOVERNANCE_PIN'; END IF;
 IF p_new_seq<old_row.seq THEN RETURN 'DENY_ROLLBACK'; END IF;
 IF p_new_seq=old_row.seq THEN
  IF p_new_hash=old_row.digest THEN RETURN 'DENY_REPLAY'; END IF;
  RETURN 'DENY_FORK'; END IF;
 IF p_old_seq<>old_row.seq OR p_old_hash<>old_row.digest
 THEN RETURN 'DENY_STALE_PREDECESSOR'; END IF;
 IF p_new_seq<>old_row.seq+1 THEN RETURN 'DENY_GAP'; END IF;
 IF p_version<old_row.key_version OR p_version>old_row.key_version+1
 THEN RETURN 'DENY_KEY_VERSION'; END IF;
 IF p_revoked AND (p_new_fp<>old_row.issuer_fp OR p_version<>old_row.key_version+1)
 THEN RETURN 'DENY_REVOKE_SUBSTITUTION'; END IF;
 IF NOT p_revoked AND p_version=old_row.key_version AND p_new_fp<>old_row.issuer_fp
 THEN RETURN 'DENY_UNVERSIONED_KEY'; END IF;
 IF NOT p_revoked AND p_version=old_row.key_version+1 AND p_new_fp=old_row.issuer_fp
 THEN RETURN 'DENY_UNCHANGED_ROTATION'; END IF;
 INSERT INTO citadel_gov_mac_ci.history VALUES(p_issuer,p_new_seq,p_new_hash);
 UPDATE citadel_gov_mac_ci.floor SET seq=p_new_seq,digest=p_new_hash,
 issuer_fp=p_new_fp,key_version=p_version,revoked=p_revoked
 WHERE issuer_id=p_issuer;
 RETURN 'ADVANCED_EVIDENCE_ONLY';
END $f$;
ALTER FUNCTION citadel_gov_mac_ci.valid(text,text,bigint,text,bigint,text,text,bigint,boolean)
 OWNER TO citadel_gov_mac_owner_ci;
ALTER FUNCTION citadel_gov_mac_ci.payload(text,text,bigint,text,bigint,text,text,bigint,boolean)
 OWNER TO citadel_gov_mac_owner_ci;
ALTER FUNCTION citadel_gov_mac_ci.issue(text,text,bigint,text,bigint,text,text,bigint,boolean)
 OWNER TO citadel_gov_mac_owner_ci;
ALTER FUNCTION citadel_gov_mac_ci.advance(text,text,bigint,text,bigint,text,text,bigint,boolean,text)
 OWNER TO citadel_gov_mac_owner_ci;
REVOKE ALL ON SCHEMA citadel_gov_mac_ci FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA citadel_gov_mac_ci FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA citadel_gov_mac_ci FROM PUBLIC;
SQL
psql -X -q -v ON_ERROR_STOP=1 -c \
 "CREATE ROLE citadel_gov_mac_issuer_ci LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '$issuer_pass';"
psql -X -q -v ON_ERROR_STOP=1 -c \
 "CREATE ROLE citadel_gov_mac_writer_ci LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '$writer_pass';"
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
GRANT USAGE ON SCHEMA citadel_gov_mac_ci TO
 citadel_gov_mac_issuer_ci,citadel_gov_mac_writer_ci;
GRANT EXECUTE ON FUNCTION citadel_gov_mac_ci.issue(
 text,text,bigint,text,bigint,text,text,bigint,boolean) TO citadel_gov_mac_issuer_ci;
GRANT EXECUTE ON FUNCTION citadel_gov_mac_ci.advance(
 text,text,bigint,text,bigint,text,text,bigint,boolean,text) TO citadel_gov_mac_writer_ci;
SQL
issuer_sql(){ PGUSER=citadel_gov_mac_issuer_ci PGPASSWORD="$issuer_pass" psql -X -qAt -v ON_ERROR_STOP=1 "$@"; }
writer_sql(){ PGUSER=citadel_gov_mac_writer_ci PGPASSWORD="$writer_pass" psql -X -qAt -v ON_ERROR_STOP=1 "$@"; }
deny_sql(){
 if [[ "$1" == writer ]]; then
  if writer_sql -c "$2" >/dev/null 2>&1; then echo 'FAIL: writer exceeded grants' >&2; exit 1; fi
 else
  if issuer_sql -c "$2" >/dev/null 2>&1; then echo 'FAIL: issuer exceeded grants' >&2; exit 1; fi
 fi
}
deny_sql writer 'SELECT * FROM citadel_gov_mac_ci.secret;'
deny_sql writer 'UPDATE citadel_gov_mac_ci.floor SET revoked=false;'
deny_sql writer "SELECT citadel_gov_mac_ci.issue('issuer-east',repeat('a',64),8,repeat('b',64),9,repeat('d',64),repeat('c',64),2,false);"
deny_sql writer 'SET ROLE citadel_gov_mac_owner_ci;'
deny_sql issuer 'SELECT * FROM citadel_gov_mac_ci.floor;'
deny_sql issuer "SELECT citadel_gov_mac_ci.advance('issuer-east',repeat('a',64),8,repeat('b',64),9,repeat('d',64),repeat('c',64),2,false,repeat('f',64));"
if PGUSER=citadel_gov_mac_writer_ci PGPASSWORD=bad_password \
 psql -X -qAt -v ON_ERROR_STOP=1 -c 'SELECT 1' >/dev/null 2>&1; then
 echo 'FAIL: incorrect password accepted' >&2; exit 1; fi
args="'issuer-east',repeat('a',64),8,repeat('b',64),9,repeat('d',64),repeat('c',64),2,false"
token="$(issuer_sql -c "SELECT citadel_gov_mac_ci.issue($args);")"
[[ "$token" =~ ^[a-f0-9]{64}$ ]] || { echo 'FAIL: proof mint' >&2; exit 1; }
forged="$(writer_sql -c "SELECT citadel_gov_mac_ci.advance($args,repeat('f',64));")"
[[ "$forged" == DENY_INVALID_PROOF ]] || { echo "FAIL: forgery $forged" >&2; exit 1; }
tampered="$(writer_sql -c "SELECT citadel_gov_mac_ci.advance('issuer-east',repeat('a',64),8,repeat('b',64),9,repeat('e',64),repeat('c',64),2,false,'$token');")"
[[ "$tampered" == DENY_INVALID_PROOF ]] || { echo "FAIL: tamper $tampered" >&2; exit 1; }
changed_revocation="$(writer_sql -c "SELECT citadel_gov_mac_ci.advance('issuer-east',repeat('a',64),8,repeat('b',64),9,repeat('d',64),repeat('c',64),2,true,'$token');")"
[[ "$changed_revocation" == DENY_INVALID_PROOF ]] || { echo "FAIL: changed revocation $changed_revocation" >&2; exit 1; }
first="$(writer_sql -c "SELECT citadel_gov_mac_ci.advance($args,'$token');")"
[[ "$first" == ADVANCED_EVIDENCE_ONLY ]] || { echo "FAIL: valid $first" >&2; exit 1; }
replay="$(writer_sql -c "SELECT citadel_gov_mac_ci.advance($args,'$token');")"
[[ "$replay" == DENY_REPLAY ]] || { echo "FAIL: replay $replay" >&2; exit 1; }
args2="'issuer-east',repeat('a',64),9,repeat('d',64),10,repeat('e',64),repeat('f',64),3,false"
token2="$(issuer_sql -c "SELECT citadel_gov_mac_ci.issue($args2);")"
advance2="$(writer_sql -c "SELECT citadel_gov_mac_ci.advance($args2,'$token2');")"
[[ "$advance2" == ADVANCED_EVIDENCE_ONLY ]] || { echo "FAIL: rotation $advance2" >&2; exit 1; }
revoke_args="'issuer-east',repeat('a',64),10,repeat('e',64),11,repeat('1',64),repeat('f',64),4,true"
revoke_token="$(issuer_sql -c "SELECT citadel_gov_mac_ci.issue($revoke_args);")"
revoke="$(writer_sql -c "SELECT citadel_gov_mac_ci.advance($revoke_args,'$revoke_token');")"
[[ "$revoke" == ADVANCED_EVIDENCE_ONLY ]] || { echo "FAIL: revocation $revoke" >&2; exit 1; }
next_args="'issuer-east',repeat('a',64),11,repeat('1',64),12,repeat('2',64),repeat('3',64),5,false"
next_token="$(issuer_sql -c "SELECT citadel_gov_mac_ci.issue($next_args);")"
resurrect="$(writer_sql -c "SELECT citadel_gov_mac_ci.advance($next_args,'$next_token');")"
[[ "$resurrect" == DENY_REVOKED_PERMANENT ]] || { echo "FAIL: resurrection $resurrect" >&2; exit 1; }
snapshot="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SELECT seq||'|'||key_version||'|'||revoked||'|'||
 (SELECT count(*) FROM citadel_gov_mac_ci.history)
 FROM citadel_gov_mac_ci.floor WHERE issuer_id='issuer-east';
COMMIT;
SQL
)"
[[ "$snapshot" == '11|4|true|3' ]] || { echo "FAIL: readback $snapshot" >&2; exit 1; }
echo 'PASS: HMAC-gated governance CAS, issuer/writer isolation, tamper, replay and revocation; HOLD'
