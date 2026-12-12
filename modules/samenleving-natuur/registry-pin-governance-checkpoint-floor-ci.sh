#!/usr/bin/env bash
# Disposable CI: monotonic signed-governance checkpoint storage, NOT signature verification.
set -euo pipefail
if [[ "$CITADEL_EPHEMERAL_CI_ONLY" != 1 || "$PGHOST" != 127.0.0.1 ||
 "$PGPORT" != 5432 || "$PGDATABASE" != postgres || "$PGUSER" != postgres ]]; then
 echo 'DENY: isolated localhost PostgreSQL CI only' >&2; exit 64
fi
writer=citadel_gov_cp_writer_ci
password="$(openssl rand -hex 24)"
schema=citadel_gov_cp_floor_ci
tmp="$(mktemp -d)"
cleanup(){
 psql -X -q -v ON_ERROR_STOP=1 <<'SQL' >/dev/null 2>&1 || true
DROP SCHEMA IF EXISTS citadel_gov_cp_floor_ci CASCADE;
DROP ROLE IF EXISTS citadel_gov_cp_writer_ci;
DROP ROLE IF EXISTS citadel_gov_cp_owner_ci;
SQL
 rm -rf "$tmp"
}
trap cleanup EXIT
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE citadel_gov_cp_owner_ci NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE SCHEMA citadel_gov_cp_floor_ci AUTHORIZATION citadel_gov_cp_owner_ci;
CREATE TABLE citadel_gov_cp_floor_ci.floor(
 issuer_id text PRIMARY KEY, governance_fingerprint char(64) NOT NULL,
 checkpoint_sequence bigint NOT NULL CHECK(checkpoint_sequence>0),
 checkpoint_sha256 char(64) NOT NULL,
 issuer_fingerprint char(64) NOT NULL,
 key_version bigint NOT NULL CHECK(key_version>0),
 revoked boolean NOT NULL DEFAULT false);
CREATE TABLE citadel_gov_cp_floor_ci.history(
 issuer_id text NOT NULL,checkpoint_sequence bigint NOT NULL,
 previous_checkpoint_sha256 char(64) NOT NULL,
 checkpoint_sha256 char(64) NOT NULL,
 issuer_fingerprint char(64) NOT NULL,key_version bigint NOT NULL,
 revoked boolean NOT NULL,
 PRIMARY KEY(issuer_id,checkpoint_sequence),
 UNIQUE(checkpoint_sha256));
ALTER TABLE citadel_gov_cp_floor_ci.floor OWNER TO citadel_gov_cp_owner_ci;
ALTER TABLE citadel_gov_cp_floor_ci.history OWNER TO citadel_gov_cp_owner_ci;
-- The synthetic root and governance fingerprint are provisioned by admin,
-- not from a submitted capsule or checkpoint.
INSERT INTO citadel_gov_cp_floor_ci.floor VALUES(
 'issuer-east',repeat('a',64),8,repeat('b',64),repeat('c',64),2,false);
CREATE FUNCTION citadel_gov_cp_floor_ci.advance(
 p_issuer text,p_governance text,p_prior_seq bigint,p_prior_sha text,
 p_seq bigint,p_sha text,p_issuer_fp text,p_key_version bigint,p_revoked boolean)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE old_row citadel_gov_cp_floor_ci.floor%ROWTYPE;
BEGIN
 IF p_issuer IS NULL OR p_issuer !~ '^[a-z0-9-]{3,80}$' OR
    p_governance IS NULL OR p_governance !~ '^[a-f0-9]{64}$' OR
    p_prior_sha IS NULL OR p_prior_sha !~ '^[a-f0-9]{64}$' OR
    p_sha IS NULL OR p_sha !~ '^[a-f0-9]{64}$' OR
    p_issuer_fp IS NULL OR p_issuer_fp !~ '^[a-f0-9]{64}$' OR
    p_prior_seq IS NULL OR p_prior_seq<1 OR p_seq IS NULL OR p_seq<1 OR
    p_key_version IS NULL OR p_key_version<1 OR p_revoked IS NULL
 THEN RETURN 'DENY_INVALID'; END IF;
 SELECT * INTO old_row FROM citadel_gov_cp_floor_ci.floor
 WHERE issuer_id=p_issuer FOR UPDATE;
 IF NOT FOUND THEN RETURN 'DENY_UNPINNED_ISSUER'; END IF;
 IF p_governance<>old_row.governance_fingerprint
 THEN RETURN 'DENY_GOVERNANCE_PIN_MISMATCH'; END IF;
 IF old_row.revoked THEN RETURN 'DENY_REVOKED_PERMANENT'; END IF;
 IF p_seq<old_row.checkpoint_sequence THEN RETURN 'DENY_CHECKPOINT_ROLLBACK'; END IF;
 IF p_seq=old_row.checkpoint_sequence THEN
  IF p_sha=old_row.checkpoint_sha256 THEN RETURN 'DENY_REPLAY'; END IF;
  RETURN 'DENY_CHECKPOINT_FORK'; END IF;
 IF p_prior_seq<>old_row.checkpoint_sequence OR
    p_prior_sha<>old_row.checkpoint_sha256
 THEN RETURN 'DENY_STALE_PREDECESSOR'; END IF;
 IF p_seq<>old_row.checkpoint_sequence+1
 THEN RETURN 'DENY_CHECKPOINT_GAP'; END IF;
 IF p_key_version<old_row.key_version OR
    p_key_version>old_row.key_version+1
 THEN RETURN 'DENY_KEY_VERSION_TRANSITION'; END IF;
 IF NOT p_revoked AND p_key_version=old_row.key_version AND
    p_issuer_fp<>old_row.issuer_fingerprint
 THEN RETURN 'DENY_KEY_CHANGE_WITHOUT_ROTATION'; END IF;
 IF NOT p_revoked AND p_key_version=old_row.key_version+1 AND
    p_issuer_fp=old_row.issuer_fingerprint
 THEN RETURN 'DENY_ROTATION_WITHOUT_NEW_KEY'; END IF;
 IF p_revoked AND (p_key_version<>old_row.key_version+1 OR
    p_issuer_fp<>old_row.issuer_fingerprint)
 THEN RETURN 'DENY_REVOKE_SUBSTITUTION'; END IF;
 IF NOT p_revoked AND EXISTS(SELECT 1 FROM citadel_gov_cp_floor_ci.history
  WHERE issuer_id=p_issuer AND issuer_fingerprint=p_issuer_fp AND
        key_version<p_key_version)
 THEN RETURN 'DENY_RETIRED_KEY_REUSE'; END IF;
 INSERT INTO citadel_gov_cp_floor_ci.history VALUES(
 p_issuer,p_seq,p_prior_sha,p_sha,p_issuer_fp,p_key_version,p_revoked);
 UPDATE citadel_gov_cp_floor_ci.floor
 SET checkpoint_sequence=p_seq,checkpoint_sha256=p_sha,
     issuer_fingerprint=p_issuer_fp,key_version=p_key_version,revoked=p_revoked
 WHERE issuer_id=p_issuer;
 RETURN 'ADVANCED_EVIDENCE_ONLY';
END $fn$;
ALTER FUNCTION citadel_gov_cp_floor_ci.advance(
 text,text,bigint,text,bigint,text,text,bigint,boolean)
 OWNER TO citadel_gov_cp_owner_ci;
REVOKE ALL ON SCHEMA citadel_gov_cp_floor_ci FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA citadel_gov_cp_floor_ci FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA citadel_gov_cp_floor_ci FROM PUBLIC;
SQL
psql -X -q -v ON_ERROR_STOP=1 -c \
 "CREATE ROLE citadel_gov_cp_writer_ci LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '$password';"
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
GRANT USAGE ON SCHEMA citadel_gov_cp_floor_ci TO citadel_gov_cp_writer_ci;
GRANT EXECUTE ON FUNCTION citadel_gov_cp_floor_ci.advance(
 text,text,bigint,text,bigint,text,text,bigint,boolean)
 TO citadel_gov_cp_writer_ci;
SQL
writer_sql(){ PGUSER="$writer" PGPASSWORD="$password" psql -X -qAt -v ON_ERROR_STOP=1 "$@"; }
deny_sql(){
 if writer_sql -c "$2" >/dev/null 2>&1; then
  echo "FAIL: unauthorized $1 accepted" >&2; exit 1; fi
}
deny_sql SELECT_FLOOR 'SELECT * FROM citadel_gov_cp_floor_ci.floor;'
deny_sql SELECT_HISTORY 'SELECT * FROM citadel_gov_cp_floor_ci.history;'
deny_sql UPDATE 'UPDATE citadel_gov_cp_floor_ci.floor SET revoked=false;'
deny_sql DELETE 'DELETE FROM citadel_gov_cp_floor_ci.history;'
deny_sql CREATE 'CREATE TABLE citadel_gov_cp_floor_ci.injected(x int);'
deny_sql OWNER 'SET ROLE citadel_gov_cp_owner_ci;'
deny_sql ADMIN 'SET ROLE postgres;'
deny_sql ALTER "ALTER ROLE $writer SUPERUSER;"
if PGUSER="$writer" PGPASSWORD=bad_password \
 psql -X -qAt -v ON_ERROR_STOP=1 -c 'SELECT 1' >/dev/null 2>&1; then
 echo 'FAIL: invalid writer password' >&2; exit 1; fi
call="SELECT $schema.advance('issuer-east',repeat('a',64),8,repeat('b',64),9,repeat('d',64),repeat('c',64),2,false);"
first="$(writer_sql -c "$call")"
[[ "$first" == ADVANCED_EVIDENCE_ONLY ]] ||
 { echo "FAIL: valid checkpoint $first" >&2; exit 1; }
replay="$(writer_sql -c "$call")"
[[ "$replay" == DENY_REPLAY ]] ||
 { echo "FAIL: replay $replay" >&2; exit 1; }
fork="$(writer_sql -c "SELECT $schema.advance('issuer-east',repeat('a',64),9,repeat('d',64),9,repeat('e',64),repeat('c',64),2,false);")"
[[ "$fork" == DENY_CHECKPOINT_FORK ]] ||
 { echo "FAIL: fork $fork" >&2; exit 1; }
bad_pin="$(writer_sql -c "SELECT $schema.advance('issuer-east',repeat('f',64),9,repeat('d',64),10,repeat('e',64),repeat('f',64),3,false);")"
[[ "$bad_pin" == DENY_GOVERNANCE_PIN_MISMATCH ]] ||
 { echo "FAIL: governance substitution $bad_pin" >&2; exit 1; }
stale="$(writer_sql -c "SELECT $schema.advance('issuer-east',repeat('a',64),8,repeat('b',64),10,repeat('e',64),repeat('f',64),3,false);")"
[[ "$stale" == DENY_STALE_PREDECESSOR ]] ||
 { echo "FAIL: stale predecessor $stale" >&2; exit 1; }
gap="$(writer_sql -c "SELECT $schema.advance('issuer-east',repeat('a',64),9,repeat('d',64),11,repeat('e',64),repeat('f',64),3,false);")"
[[ "$gap" == DENY_CHECKPOINT_GAP ]] ||
 { echo "FAIL: checkpoint gap $gap" >&2; exit 1; }
unversioned="$(writer_sql -c "SELECT $schema.advance('issuer-east',repeat('a',64),9,repeat('d',64),10,repeat('e',64),repeat('f',64),2,false);")"
[[ "$unversioned" == DENY_KEY_CHANGE_WITHOUT_ROTATION ]] ||
 { echo "FAIL: unversioned key change $unversioned" >&2; exit 1; }
rotation="SELECT $schema.advance('issuer-east',repeat('a',64),9,repeat('d',64),10,repeat('e',64),repeat('f',64),3,false);"
writer_sql <<'SQL' >"$tmp/rollback"
BEGIN;
SELECT citadel_gov_cp_floor_ci.advance(
 'issuer-east',repeat('a',64),9,repeat('d',64),10,repeat('e',64),repeat('f',64),3,false);
ROLLBACK;
SQL
grep -qx 'ADVANCED_EVIDENCE_ONLY' "$tmp/rollback" ||
 { echo 'FAIL: rollback setup' >&2; exit 1; }
rolled="$(writer_sql -c "$rotation")"
[[ "$rolled" == ADVANCED_EVIDENCE_ONLY ]] ||
 { echo "FAIL: rolled-back transaction persisted $rolled" >&2; exit 1; }
# Two writers racing the exact same candidate: one commits, one replays.
race="SELECT $schema.advance('issuer-east',repeat('a',64),10,repeat('e',64),11,repeat('1',64),repeat('f',64),3,false);"
writer_sql -c "$race" >"$tmp/a" &
a=$!
writer_sql -c "$race" >"$tmp/b" &
b=$!
wait "$a"
wait "$b"
results="$(cat "$tmp/a" "$tmp/b" | sort)"
expected="$(printf 'ADVANCED_EVIDENCE_ONLY\nDENY_REPLAY' | sort)"
[[ "$results" == "$expected" ]] ||
 { echo "FAIL: concurrent CAS $results" >&2; exit 1; }
revoke="$(writer_sql -c "SELECT $schema.advance('issuer-east',repeat('a',64),11,repeat('1',64),12,repeat('2',64),repeat('f',64),4,true);")"
[[ "$revoke" == ADVANCED_EVIDENCE_ONLY ]] ||
 { echo "FAIL: signed revocation shape $revoke" >&2; exit 1; }
resurrect="$(writer_sql -c "SELECT $schema.advance('issuer-east',repeat('a',64),12,repeat('2',64),13,repeat('3',64),repeat('4',64),5,false);")"
[[ "$resurrect" == DENY_REVOKED_PERMANENT ]] ||
 { echo "FAIL: revoked issuer resurrected $resurrect" >&2; exit 1; }
snapshot="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SELECT f.checkpoint_sequence||'|'||f.key_version||'|'||f.revoked||'|'||
 (SELECT count(*) FROM citadel_gov_cp_floor_ci.history)
 FROM citadel_gov_cp_floor_ci.floor f WHERE issuer_id='issuer-east';
COMMIT;
SQL
)"
[[ "$snapshot" == '12|4|true|4' ]] ||
 { echo "FAIL: independent readback $snapshot" >&2; exit 1; }
echo 'PASS: monotonic governance checkpoint CAS, concurrent replay/fork, revocation and ACL; HOLD'
