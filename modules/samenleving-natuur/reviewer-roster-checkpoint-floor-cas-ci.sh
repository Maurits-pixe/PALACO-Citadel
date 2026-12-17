#!/usr/bin/env bash
# Disposable CI: monotonic and race-safe checkpoint floor, never a live witness.
set -euo pipefail
if [[ "$CITADEL_EPHEMERAL_CI_ONLY" != 1 ||
 "$PGHOST" != 127.0.0.1 || "$PGPORT" != 5432 ||
 "$PGDATABASE" != postgres || "$PGUSER" != postgres ]]; then
 echo 'DENY: disposable PostgreSQL CI admin only' >&2; exit 64
fi
tmp="$(mktemp -d)"
holder=''
cleanup(){
 if [[ -n "$holder" ]]; then kill "$holder" 2>/dev/null || true; wait "$holder" 2>/dev/null || true; fi
 psql -X -q -v ON_ERROR_STOP=1 -c 'DROP SCHEMA IF EXISTS citadel_checkpoint_floor_ci CASCADE' >/dev/null 2>&1 || true
 rm -rf "$tmp"
}
trap cleanup EXIT
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE SCHEMA citadel_checkpoint_floor_ci;
CREATE TABLE citadel_checkpoint_floor_ci.floor(
 registry_key text PRIMARY KEY,
 checkpoint_sequence bigint NOT NULL CHECK(checkpoint_sequence>0),
 roster_generation bigint NOT NULL CHECK(roster_generation>0),
 roster_sha256 char(64) NOT NULL,
 revision bigint NOT NULL DEFAULT 1 CHECK(revision>0)
);
CREATE TABLE citadel_checkpoint_floor_ci.transitions(
 registry_key text NOT NULL,
 revision bigint NOT NULL,
 previous_sequence bigint NOT NULL,
 next_sequence bigint NOT NULL,
 previous_sha256 char(64) NOT NULL,
 next_sha256 char(64) NOT NULL,
 PRIMARY KEY (registry_key,revision)
);
INSERT INTO citadel_checkpoint_floor_ci.floor
 VALUES('citadel-draft',44,12,repeat('a',64),1);
-- Synthetic prevalidated input; real signature verification and authenticated
-- witness retrieval are NOT performed by this SQL function.
CREATE FUNCTION citadel_checkpoint_floor_ci.advance(
 p_registry text,p_expected_sequence bigint,p_expected_sha char(64),
 p_next_sequence bigint,p_next_generation bigint,p_next_sha char(64))
RETURNS text LANGUAGE plpgsql AS $fn$
DECLARE current_row citadel_checkpoint_floor_ci.floor%ROWTYPE;
BEGIN
 IF p_registry !~ '^[a-z0-9-]{3,80}$' OR
    p_expected_sha !~ '^[0-9a-f]{64}$' OR
    p_next_sha !~ '^[0-9a-f]{64}$' OR
    p_expected_sequence<1 OR p_next_sequence<1 OR p_next_generation<1
 THEN RETURN 'DENY_INVALID'; END IF;
 SELECT * INTO current_row FROM citadel_checkpoint_floor_ci.floor
 WHERE registry_key=p_registry FOR UPDATE;
 IF NOT FOUND THEN RETURN 'DENY_UNKNOWN_REGISTRY'; END IF;
 IF p_next_sequence<current_row.checkpoint_sequence
 THEN RETURN 'DENY_CHECKPOINT_ROLLBACK'; END IF;
 IF p_next_sequence=current_row.checkpoint_sequence THEN
  IF p_next_generation=current_row.roster_generation AND
     p_next_sha=current_row.roster_sha256
  THEN RETURN 'UNCHANGED'; END IF;
  RETURN 'DENY_CHECKPOINT_FORK';
 END IF;
 IF current_row.checkpoint_sequence<>p_expected_sequence OR
    current_row.roster_sha256<>p_expected_sha
 THEN RETURN 'DENY_STALE_CAS'; END IF;
 IF p_next_generation<current_row.roster_generation
 THEN RETURN 'DENY_GENERATION_ROLLBACK'; END IF;
 IF p_next_generation=current_row.roster_generation AND
    p_next_sha<>current_row.roster_sha256
 THEN RETURN 'DENY_GENERATION_FORK'; END IF;
 UPDATE citadel_checkpoint_floor_ci.floor
 SET checkpoint_sequence=p_next_sequence,
     roster_generation=p_next_generation,roster_sha256=p_next_sha,
     revision=current_row.revision+1
 WHERE registry_key=p_registry;
 INSERT INTO citadel_checkpoint_floor_ci.transitions VALUES(
 p_registry,current_row.revision+1,current_row.checkpoint_sequence,
 p_next_sequence,current_row.roster_sha256,p_next_sha);
 RETURN 'ADVANCED';
END $fn$;
SQL
# Session A stages an advanced checkpoint; Session B competes with stale CAS.
psql -X -qAt -v ON_ERROR_STOP=1 >"$tmp/a.log" 2>&1 <<SQL &
BEGIN;
SELECT citadel_checkpoint_floor_ci.advance(
 'citadel-draft',44,repeat('a',64),45,13,repeat('b',64));
\! touch "$tmp/staged"
SELECT pg_sleep(3);
COMMIT;
SQL
holder=$!
for i in $(seq 1 100); do
 [[ -e "$tmp/staged" ]] && break
 if ! kill -0 "$holder" 2>/dev/null; then cat "$tmp/a.log" >&2; exit 1; fi
 sleep 0.05
done
[[ -e "$tmp/staged" ]] || { echo 'FAIL: checkpoint update not staged' >&2; exit 1; }
loser="$(psql -X -qAt -v ON_ERROR_STOP=1 -c \
 "SELECT citadel_checkpoint_floor_ci.advance('citadel-draft',44,repeat('a',64),46,13,repeat('c',64))")"
wait "$holder"
holder=''
grep -qx 'ADVANCED' "$tmp/a.log" || { cat "$tmp/a.log" >&2; exit 1; }
[[ "$loser" == DENY_STALE_CAS ]] || { echo "FAIL: stale concurrent CAS: $loser" >&2; exit 1; }

psql -X -v ON_ERROR_STOP=1 <<'SQL'
DO $check$
DECLARE result text;
BEGIN
 result:=citadel_checkpoint_floor_ci.advance(
 'citadel-draft',45,repeat('b',64),44,12,repeat('a',64));
 IF result<>'DENY_CHECKPOINT_ROLLBACK'
 THEN RAISE EXCEPTION 'FAIL: checkpoint rollback: %',result; END IF;
 result:=citadel_checkpoint_floor_ci.advance(
 'citadel-draft',45,repeat('b',64),45,13,repeat('c',64));
 IF result<>'DENY_CHECKPOINT_FORK'
 THEN RAISE EXCEPTION 'FAIL: same sequence fork: %',result; END IF;
 result:=citadel_checkpoint_floor_ci.advance(
 'citadel-draft',45,repeat('b',64),46,12,repeat('b',64));
 IF result<>'DENY_GENERATION_ROLLBACK'
 THEN RAISE EXCEPTION 'FAIL: generation rollback: %',result; END IF;
 result:=citadel_checkpoint_floor_ci.advance(
 'citadel-draft',45,repeat('b',64),46,13,repeat('c',64));
 IF result<>'DENY_GENERATION_FORK'
 THEN RAISE EXCEPTION 'FAIL: same generation fork: %',result; END IF;
 result:=citadel_checkpoint_floor_ci.advance(
 'citadel-draft',45,repeat('b',64),45,13,repeat('b',64));
 IF result<>'UNCHANGED' THEN RAISE EXCEPTION 'FAIL: identical replay: %',result; END IF;
 IF (SELECT count(*) FROM citadel_checkpoint_floor_ci.transitions)<>1
 THEN RAISE EXCEPTION 'FAIL: denial or replay created audit entry'; END IF;
 IF NOT EXISTS (SELECT 1 FROM citadel_checkpoint_floor_ci.floor WHERE
 registry_key='citadel-draft' AND checkpoint_sequence=45 AND
 roster_generation=13 AND roster_sha256=repeat('b',64) AND revision=2)
 THEN RAISE EXCEPTION 'FAIL: committed floor mutated'; END IF;
END $check$;
BEGIN;
DO $check$
BEGIN
 IF citadel_checkpoint_floor_ci.advance(
 'citadel-draft',45,repeat('b',64),46,14,repeat('d',64))
 <>'ADVANCED' THEN RAISE EXCEPTION 'FAIL: speculative next floor'; END IF;
END $check$;
ROLLBACK;
DO $check$
DECLARE result text;
BEGIN
 IF (SELECT count(*) FROM citadel_checkpoint_floor_ci.transitions)<>1
 OR (SELECT checkpoint_sequence FROM citadel_checkpoint_floor_ci.floor
 WHERE registry_key='citadel-draft')<>45
 THEN RAISE EXCEPTION 'FAIL: rollback leaked floor or audit change'; END IF;
 result:=citadel_checkpoint_floor_ci.advance(
 'citadel-draft',45,repeat('b',64),46,14,repeat('d',64));
 IF result<>'ADVANCED' THEN RAISE EXCEPTION 'FAIL: retry after rollback: %',result; END IF;
 IF (SELECT count(*) FROM citadel_checkpoint_floor_ci.transitions)<>2
 THEN RAISE EXCEPTION 'FAIL: missing atomic audit transition'; END IF;
END $check$;
SQL
# After COMMIT a fresh READ ONLY session must see both floor and matching audit.
observed="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SELECT f.checkpoint_sequence||'|'||f.roster_generation||'|'||
 f.roster_sha256||'|'||f.revision||'|'||
 (SELECT count(*) FROM citadel_checkpoint_floor_ci.transitions)
 FROM citadel_checkpoint_floor_ci.floor f WHERE registry_key='citadel-draft';
COMMIT;
SQL
)"
expected="46|14|$(printf 'd%.0s' {1..64})|3|2"
[[ "$observed" == "$expected" ]] || { echo "FAIL: inconsistent committed floor or audit readback: $observed" >&2; exit 1; }
echo 'PASS: disposable checkpoint floor CAS, concurrency, anti-fork, rollback and atomic audit; HOLD'
