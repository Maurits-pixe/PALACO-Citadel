#!/usr/bin/env bash
# Disposable PostgreSQL issuer trust pin: independent read capability.
set -euo pipefail
if [[ "$CITADEL_EPHEMERAL_CI_ONLY" != 1 || "$PGHOST" != 127.0.0.1 ||
 "$PGPORT" != 5432 || "$PGDATABASE" != postgres || "$PGUSER" != postgres ]]; then
 echo 'DENY: isolated localhost PostgreSQL CI only' >&2; exit 64
fi
password="$(openssl rand -hex 24)"
schema=citadel_issuer_trust_pin_ci
cleanup(){
 psql -X -q -v ON_ERROR_STOP=1 <<'SQL' >/dev/null 2>&1 || true
DROP SCHEMA IF EXISTS citadel_issuer_trust_pin_ci CASCADE;
DROP ROLE IF EXISTS citadel_issuer_pin_reader_ci;
DROP ROLE IF EXISTS citadel_issuer_pin_owner_ci;
SQL
}
trap cleanup EXIT
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE citadel_issuer_pin_owner_ci NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
CREATE SCHEMA citadel_issuer_trust_pin_ci AUTHORIZATION citadel_issuer_pin_owner_ci;
CREATE TABLE citadel_issuer_trust_pin_ci.anchors(
 issuer_id text PRIMARY KEY,active_fingerprint char(64) NOT NULL,
 version bigint NOT NULL CHECK(version>0),revoked boolean NOT NULL DEFAULT false,
 CHECK(issuer_id ~ '^[a-z0-9-]{3,80}$'),
 CHECK(active_fingerprint ~ '^[a-f0-9]{64}$'));
CREATE TABLE citadel_issuer_trust_pin_ci.history(
 issuer_id text NOT NULL,version bigint NOT NULL,
 fingerprint char(64) NOT NULL,revoked boolean NOT NULL,
 PRIMARY KEY(issuer_id,version));
ALTER TABLE citadel_issuer_trust_pin_ci.anchors OWNER TO citadel_issuer_pin_owner_ci;
ALTER TABLE citadel_issuer_trust_pin_ci.history OWNER TO citadel_issuer_pin_owner_ci;
INSERT INTO citadel_issuer_trust_pin_ci.anchors
 VALUES('issuer-east',repeat('a',64),1,false);
INSERT INTO citadel_issuer_trust_pin_ci.history
 VALUES('issuer-east',1,repeat('a',64),false);
CREATE FUNCTION citadel_issuer_trust_pin_ci.lookup(
 p_issuer text,p_fingerprint text,p_minimum_version bigint)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE old_row citadel_issuer_trust_pin_ci.anchors%ROWTYPE;
BEGIN
 IF p_issuer IS NULL OR p_issuer !~ '^[a-z0-9-]{3,80}$' OR
    p_fingerprint IS NULL OR p_fingerprint !~ '^[a-f0-9]{64}$' OR
    p_minimum_version IS NULL OR p_minimum_version<1
 THEN RETURN 'DENY_INVALID'; END IF;
 SELECT * INTO old_row FROM citadel_issuer_trust_pin_ci.anchors
 WHERE issuer_id=p_issuer;
 IF NOT FOUND THEN RETURN 'DENY_UNPINNED_ISSUER'; END IF;
 IF old_row.revoked THEN RETURN 'DENY_REVOKED_ISSUER'; END IF;
 IF old_row.version<p_minimum_version THEN RETURN 'DENY_VERSION_ROLLBACK'; END IF;
 IF old_row.active_fingerprint<>p_fingerprint THEN RETURN 'DENY_PIN_MISMATCH'; END IF;
 RETURN 'PIN_MATCHED_EVIDENCE_ONLY';
END $fn$;
CREATE FUNCTION citadel_issuer_trust_pin_ci.transition(
 p_issuer text,p_prior_version bigint,p_prior_fingerprint text,
 p_next_version bigint,p_next_fingerprint text,p_revoke boolean)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE old_row citadel_issuer_trust_pin_ci.anchors%ROWTYPE;
BEGIN
 IF p_issuer IS NULL OR p_issuer !~ '^[a-z0-9-]{3,80}$' OR
    p_prior_version IS NULL OR p_prior_version<1 OR
    p_next_version IS NULL OR p_next_version<1 OR
    p_prior_fingerprint IS NULL OR p_prior_fingerprint !~ '^[a-f0-9]{64}$' OR
    p_next_fingerprint IS NULL OR p_next_fingerprint !~ '^[a-f0-9]{64}$' OR
    p_revoke IS NULL THEN RETURN 'DENY_INVALID'; END IF;
 SELECT * INTO old_row FROM citadel_issuer_trust_pin_ci.anchors
 WHERE issuer_id=p_issuer FOR UPDATE;
 IF NOT FOUND THEN RETURN 'DENY_UNPINNED_ISSUER'; END IF;
 IF old_row.revoked THEN RETURN 'DENY_REVOKED_PERMANENT'; END IF;
 IF p_prior_version<>old_row.version OR p_prior_fingerprint<>old_row.active_fingerprint
 THEN RETURN 'DENY_STALE_PREDECESSOR'; END IF;
 IF p_next_version<=old_row.version THEN RETURN 'DENY_VERSION_ROLLBACK'; END IF;
 IF p_next_version<>old_row.version+1 THEN RETURN 'DENY_VERSION_GAP'; END IF;
 IF EXISTS(SELECT 1 FROM citadel_issuer_trust_pin_ci.history
  WHERE issuer_id=p_issuer AND fingerprint=p_next_fingerprint)
 THEN
  IF NOT p_revoke THEN RETURN 'DENY_FINGERPRINT_REUSE'; END IF;
  IF p_next_fingerprint<>old_row.active_fingerprint
  THEN RETURN 'DENY_REVOKE_KEY_SUBSTITUTION'; END IF;
 END IF;
 IF NOT p_revoke AND p_next_fingerprint=old_row.active_fingerprint
 THEN RETURN 'DENY_UNCHANGED_KEY'; END IF;
 IF p_revoke AND p_next_fingerprint<>old_row.active_fingerprint
 THEN RETURN 'DENY_REVOKE_KEY_SUBSTITUTION'; END IF;
 -- Revocation records the current fingerprint in a separate version;
 -- history version uniqueness protects the sequence.
 INSERT INTO citadel_issuer_trust_pin_ci.history
 VALUES(p_issuer,p_next_version,p_next_fingerprint,p_revoke);
 UPDATE citadel_issuer_trust_pin_ci.anchors
 SET active_fingerprint=p_next_fingerprint,version=p_next_version,revoked=p_revoke
 WHERE issuer_id=p_issuer;
 RETURN 'UPDATED_EVIDENCE_ONLY';
END $fn$;
ALTER FUNCTION citadel_issuer_trust_pin_ci.lookup(text,text,bigint)
 OWNER TO citadel_issuer_pin_owner_ci;
ALTER FUNCTION citadel_issuer_trust_pin_ci.transition(text,bigint,text,bigint,text,boolean)
 OWNER TO citadel_issuer_pin_owner_ci;
REVOKE ALL ON SCHEMA citadel_issuer_trust_pin_ci FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA citadel_issuer_trust_pin_ci FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA citadel_issuer_trust_pin_ci FROM PUBLIC;
SQL
psql -X -q -v ON_ERROR_STOP=1 -c \
 "CREATE ROLE citadel_issuer_pin_reader_ci LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD '$password';"
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
GRANT USAGE ON SCHEMA citadel_issuer_trust_pin_ci TO citadel_issuer_pin_reader_ci;
GRANT EXECUTE ON FUNCTION citadel_issuer_trust_pin_ci.lookup(text,text,bigint)
 TO citadel_issuer_pin_reader_ci;
SQL
reader_sql(){ PGUSER=citadel_issuer_pin_reader_ci PGPASSWORD="$password" psql -X -qAt -v ON_ERROR_STOP=1 "$@"; }
deny_sql(){
 if reader_sql -c "$2" >/dev/null 2>&1; then
  echo "FAIL: unauthorized $1 accepted" >&2; exit 1; fi
}
deny_sql SELECT_ANCHORS 'SELECT * FROM citadel_issuer_trust_pin_ci.anchors;'
deny_sql SELECT_HISTORY 'SELECT * FROM citadel_issuer_trust_pin_ci.history;'
deny_sql UPDATE 'UPDATE citadel_issuer_trust_pin_ci.anchors SET revoked=false;'
deny_sql DELETE 'DELETE FROM citadel_issuer_trust_pin_ci.history;'
deny_sql INSERT "INSERT INTO citadel_issuer_trust_pin_ci.anchors VALUES('forged',repeat('f',64),1,false);"
deny_sql ROTATE "SELECT citadel_issuer_trust_pin_ci.transition('issuer-east',1,repeat('a',64),2,repeat('b',64),false);"
deny_sql ADMIN 'SET ROLE postgres;'
deny_sql OWNER 'SET ROLE citadel_issuer_pin_owner_ci;'
deny_sql CREATE 'CREATE TABLE citadel_issuer_trust_pin_ci.forged(x int);'
if PGUSER=citadel_issuer_pin_reader_ci PGPASSWORD=bad_password \
 psql -X -qAt -v ON_ERROR_STOP=1 -c 'SELECT 1' >/dev/null 2>&1; then
 echo 'FAIL: wrong password authenticated' >&2; exit 1; fi
lookup="SELECT $schema.lookup('issuer-east',repeat('a',64),1);"
check="$(reader_sql -c "$lookup")"
[[ "$check" == PIN_MATCHED_EVIDENCE_ONLY ]] ||
 { echo "FAIL: original pin: $check" >&2; exit 1; }
mismatch="$(reader_sql -c "SELECT $schema.lookup('issuer-east',repeat('f',64),1);")"
[[ "$mismatch" == DENY_PIN_MISMATCH ]] ||
 { echo "FAIL: attacker key: $mismatch" >&2; exit 1; }
unknown="$(reader_sql -c "SELECT $schema.lookup('unknown-issuer',repeat('a',64),1);")"
[[ "$unknown" == DENY_UNPINNED_ISSUER ]] ||
 { echo "FAIL: unknown issuer: $unknown" >&2; exit 1; }
backward="$(reader_sql -c "SELECT $schema.lookup('issuer-east',repeat('a',64),2);")"
[[ "$backward" == DENY_VERSION_ROLLBACK ]] ||
 { echo "FAIL: pin version: $backward" >&2; exit 1; }
admin_transition(){ psql -X -qAt -v ON_ERROR_STOP=1 -c "$1"; }
rotate="SELECT $schema.transition('issuer-east',1,repeat('a',64),2,repeat('b',64),false);"
rotated="$(admin_transition "$rotate")"
[[ "$rotated" == UPDATED_EVIDENCE_ONLY ]] ||
 { echo "FAIL: rotate: $rotated" >&2; exit 1; }
old="$(reader_sql -c "$lookup")"
[[ "$old" == DENY_PIN_MISMATCH ]] ||
 { echo "FAIL: obsolete pin: $old" >&2; exit 1; }
current="$(reader_sql -c "SELECT $schema.lookup('issuer-east',repeat('b',64),2);")"
[[ "$current" == PIN_MATCHED_EVIDENCE_ONLY ]] ||
 { echo "FAIL: rotated pin: $current" >&2; exit 1; }
reused="$(admin_transition "SELECT $schema.transition('issuer-east',2,repeat('b',64),3,repeat('a',64),false);")"
[[ "$reused" == DENY_FINGERPRINT_REUSE ]] ||
 { echo "FAIL: key reused: $reused" >&2; exit 1; }
stale="$(admin_transition "$rotate")"
[[ "$stale" == DENY_STALE_PREDECESSOR ]] ||
 { echo "FAIL: stale transition: $stale" >&2; exit 1; }
gap="$(admin_transition "SELECT $schema.transition('issuer-east',2,repeat('b',64),4,repeat('c',64),false);")"
[[ "$gap" == DENY_VERSION_GAP ]] ||
 { echo "FAIL: skipped issuer version: $gap" >&2; exit 1; }
revoked="$(admin_transition "SELECT $schema.transition('issuer-east',2,repeat('b',64),3,repeat('b',64),true);")"
[[ "$revoked" == UPDATED_EVIDENCE_ONLY ]] ||
 { echo "FAIL: revoke: $revoked" >&2; exit 1; }
denied="$(reader_sql -c "SELECT $schema.lookup('issuer-east',repeat('b',64),3);")"
[[ "$denied" == DENY_REVOKED_ISSUER ]] ||
 { echo "FAIL: revoked issuer: $denied" >&2; exit 1; }
restore="$(admin_transition "SELECT $schema.transition('issuer-east',3,repeat('b',64),4,repeat('c',64),false);")"
[[ "$restore" == DENY_REVOKED_PERMANENT ]] ||
 { echo "FAIL: resurrection: $restore" >&2; exit 1; }
# psql can include transaction command tags in some client/runtime versions.
# Extract exactly the typed result row while keeping the READ ONLY transaction.
# Never infer PASS from the mere presence of a matching substring.
snapshot="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL' |
BEGIN READ ONLY;
SELECT a.version||'|'||a.revoked||'|'||
 (SELECT count(*) FROM citadel_issuer_trust_pin_ci.history h
 WHERE h.issuer_id=a.issuer_id)
 FROM citadel_issuer_trust_pin_ci.anchors a WHERE a.issuer_id='issuer-east';
COMMIT;
SQL
grep -E '^[0-9]+\|(true|false)\|[0-9]+
 { echo "FAIL: final read-only state: $snapshot" >&2; exit 1; }
echo 'PASS: issuer pin read-only role, version fencing and irreversible revocation; HOLD'
)"
[[ "$snapshot" == '3|true|3' ]] ||
 { echo "FAIL: final read-only state: $snapshot" >&2; exit 1; }
echo 'PASS: issuer pin read-only role, version fencing and irreversible revocation; HOLD'
