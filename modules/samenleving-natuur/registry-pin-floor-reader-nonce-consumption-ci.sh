#!/usr/bin/env bash
# Disposable CI: PostgreSQL global nonce uniqueness and atomic consumption.
set -euo pipefail
if [[ "$CITADEL_EPHEMERAL_CI_ONLY" != 1 || "$PGHOST" != 127.0.0.1 ||
 "$PGPORT" != 5432 || "$PGDATABASE" != postgres || "$PGUSER" != postgres ]]; then
 echo 'DENY: disposable PostgreSQL admin CI only' >&2; exit 64
fi
tmp="$(mktemp -d)"
holder=''
cleanup(){
 if [[ -n "$holder" ]]; then kill "$holder" 2>/dev/null || true; wait "$holder" 2>/dev/null || true; fi
 psql -X -q -v ON_ERROR_STOP=1 -c 'DROP SCHEMA IF EXISTS citadel_challenge_consume_ci CASCADE;' >/dev/null 2>&1 || true
 rm -rf "$tmp"
}
trap cleanup EXIT
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE SCHEMA citadel_challenge_consume_ci;
CREATE TABLE citadel_challenge_consume_ci.consumed(
 nonce_sha256 char(64) PRIMARY KEY,
 registry_key text NOT NULL,
 checkpoint_sequence bigint NOT NULL CHECK(checkpoint_sequence>0),
 floor_revision bigint NOT NULL CHECK(floor_revision>0),
 floor_roster_sha256 char(64) NOT NULL,
 reader_fingerprint char(64) NOT NULL,
 challenge_digest char(64) NOT NULL,
 consumed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE FUNCTION citadel_challenge_consume_ci.consume(
 p_nonce char(64),p_registry text,p_seq bigint,p_revision bigint,
 p_roster char(64),p_reader char(64),p_digest char(64))
RETURNS text LANGUAGE plpgsql AS $fn$
DECLARE inserted bigint;
BEGIN
 IF p_nonce IS NULL OR p_nonce !~ '^[0-9a-f]{64}$' OR
    p_registry IS NULL OR p_registry !~ '^[a-z0-9-]{3,80}$' OR
    p_seq IS NULL OR p_seq<1 OR p_revision IS NULL OR p_revision<1 OR
    p_roster IS NULL OR p_roster !~ '^[0-9a-f]{64}$' OR
    p_reader IS NULL OR p_reader !~ '^[0-9a-f]{64}$' OR
    p_digest IS NULL OR p_digest !~ '^[0-9a-f]{64}$'
 THEN RETURN 'DENY_INVALID_CHALLENGE'; END IF;
 INSERT INTO citadel_challenge_consume_ci.consumed(
  nonce_sha256,registry_key,checkpoint_sequence,floor_revision,
  floor_roster_sha256,reader_fingerprint,challenge_digest)
 VALUES(p_nonce,p_registry,p_seq,p_revision,p_roster,p_reader,p_digest)
 ON CONFLICT (nonce_sha256) DO NOTHING;
 GET DIAGNOSTICS inserted = ROW_COUNT;
 IF inserted=1 THEN RETURN 'CONSUMED_EVIDENCE_ONLY'; END IF;
 RETURN 'DENY_NONCE_REPLAY';
END $fn$;
REVOKE ALL ON SCHEMA citadel_challenge_consume_ci FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA citadel_challenge_consume_ci FROM PUBLIC;
REVOKE ALL ON FUNCTION citadel_challenge_consume_ci.consume(
 char(64),text,bigint,bigint,char(64),char(64),char(64)) FROM PUBLIC;
SQL
# Concurrent sessions compete on a nonce. The holder commits first.
psql -X -qAt -v ON_ERROR_STOP=1 >"$tmp/holder.log" 2>&1 <<SQL &
BEGIN;
SELECT citadel_challenge_consume_ci.consume(
 repeat('a',64),'citadel-draft',44,7,repeat('b',64),repeat('c',64),repeat('d',64));
\! touch "$tmp/reserved"
SELECT pg_sleep(2);
COMMIT;
SQL
holder=$!
for i in $(seq 1 100); do
 [[ -e "$tmp/reserved" ]] && break
 if ! kill -0 "$holder" 2>/dev/null; then cat "$tmp/holder.log" >&2; exit 1; fi
 sleep 0.02
done
[[ -e "$tmp/reserved" ]] || { echo 'FAIL: concurrent nonce not staged' >&2; exit 1; }
conflict="$(psql -X -qAt -v ON_ERROR_STOP=1 -c \
 "SELECT citadel_challenge_consume_ci.consume(repeat('a',64),
 'other-registry',45,8,repeat('e',64),repeat('f',64),repeat('9',64))")"
wait "$holder"
holder=''
grep -qx 'CONSUMED_EVIDENCE_ONLY' "$tmp/holder.log" ||
 { echo 'FAIL: first nonce not committed' >&2; cat "$tmp/holder.log" >&2; exit 1; }
[[ "$conflict" == 'DENY_NONCE_REPLAY' ]] ||
 { echo "FAIL: concurrent nonce replay accepted: $conflict" >&2; exit 1; }
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
DO $qa$
DECLARE result text;
BEGIN
 result:=citadel_challenge_consume_ci.consume(
 repeat('a',64),'citadel-draft',44,7,repeat('b',64),repeat('c',64),repeat('d',64));
 IF result<>'DENY_NONCE_REPLAY' THEN RAISE EXCEPTION 'FAIL: same request reused: %',result; END IF;
 result:=citadel_challenge_consume_ci.consume(
 repeat('a',64),'foreign-registry',44,7,repeat('b',64),repeat('c',64),repeat('d',64));
 IF result<>'DENY_NONCE_REPLAY' THEN RAISE EXCEPTION 'FAIL: cross-registry reuse: %',result; END IF;
 result:=citadel_challenge_consume_ci.consume(
 repeat('g',64),'citadel-draft',44,7,repeat('b',64),repeat('c',64),repeat('d',64));
 IF result<>'DENY_INVALID_CHALLENGE' THEN RAISE EXCEPTION 'FAIL: invalid nonce: %',result; END IF;
 IF (SELECT count(*) FROM citadel_challenge_consume_ci.consumed)<>1
 THEN RAISE EXCEPTION 'FAIL: replay inserted additional rows'; END IF;
END $qa$;
BEGIN;
DO $qa$
BEGIN
 IF citadel_challenge_consume_ci.consume(
 repeat('e',64),'citadel-draft',44,7,repeat('b',64),repeat('c',64),repeat('d',64))
 <>'CONSUMED_EVIDENCE_ONLY'
 THEN RAISE EXCEPTION 'FAIL: staged nonce should insert'; END IF;
END $qa$;
ROLLBACK;
DO $qa$
BEGIN
 IF (SELECT count(*) FROM citadel_challenge_consume_ci.consumed)<>1
 THEN RAISE EXCEPTION 'FAIL: rollback leaked nonce'; END IF;
 IF citadel_challenge_consume_ci.consume(
 repeat('e',64),'citadel-draft',44,7,repeat('b',64),repeat('c',64),repeat('d',64))
 <>'CONSUMED_EVIDENCE_ONLY'
 THEN RAISE EXCEPTION 'FAIL: rollback did not permit retry'; END IF;
END $qa$;
SQL
readback="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SELECT count(*)||'|'||
 count(*) FILTER (WHERE nonce_sha256=repeat('a',64))||'|'||
 count(*) FILTER (WHERE nonce_sha256=repeat('e',64))
 FROM citadel_challenge_consume_ci.consumed;
COMMIT;
SQL
)"
[[ "$readback" == '2|1|1' ]] ||
 { echo "FAIL: unexpected committed nonce state: $readback" >&2; exit 1; }
echo 'PASS: atomic global nonce uniqueness, replay denial, concurrency, rollback and readback; HOLD'
