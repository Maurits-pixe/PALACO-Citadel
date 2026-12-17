#!/usr/bin/env bash
# Disposable CI: monotonic attestation sequence + evidence digest handoff.
set -euo pipefail
if [[ "$CITADEL_EPHEMERAL_CI_ONLY" != 1 || "$PGHOST" != 127.0.0.1 ||
 "$PGPORT" != 5432 || "$PGDATABASE" != postgres || "$PGUSER" != postgres ]]; then
 echo 'DENY: isolated localhost PostgreSQL administrator CI only' >&2
 exit 64
fi
tmp="$(mktemp -d)"
holder=''
cleanup(){
 if [[ -n "$holder" ]]; then kill "$holder" 2>/dev/null || true; wait "$holder" 2>/dev/null || true; fi
 psql -X -q -v ON_ERROR_STOP=1 -c \
  'DROP SCHEMA IF EXISTS citadel_attestation_sequence_ci CASCADE;' >/dev/null 2>&1 || true
 rm -rf "$tmp"
}
trap cleanup EXIT
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE SCHEMA citadel_attestation_sequence_ci;
CREATE TABLE citadel_attestation_sequence_ci.floor(
 registry_key text NOT NULL,
 attestor_fingerprint char(64) NOT NULL,
 sequence bigint NOT NULL CHECK(sequence>0),
 attestation_sha256 char(64) NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 PRIMARY KEY(registry_key,attestor_fingerprint)
);
CREATE TABLE citadel_attestation_sequence_ci.transitions(
 registry_key text NOT NULL,
 attestor_fingerprint char(64) NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 prior_sequence bigint NOT NULL,
 next_sequence bigint NOT NULL,
 prior_attestation_sha256 char(64) NOT NULL,
 next_attestation_sha256 char(64) NOT NULL,
 PRIMARY KEY(registry_key,attestor_fingerprint,revision)
);
CREATE FUNCTION citadel_attestation_sequence_ci.advance(
 p_registry text,p_attestor text,p_prior_seq bigint,p_prior_hash text,
 p_next_seq bigint,p_next_hash text)
RETURNS text LANGUAGE plpgsql
SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE old_row citadel_attestation_sequence_ci.floor%ROWTYPE;
BEGIN
 IF p_registry IS NULL OR p_registry !~ '^[a-z0-9-]{3,80}$' OR
    p_attestor IS NULL OR p_attestor !~ '^[0-9a-f]{64}$' OR
    p_prior_hash IS NULL OR p_prior_hash !~ '^[0-9a-f]{64}$' OR
    p_next_hash IS NULL OR p_next_hash !~ '^[0-9a-f]{64}$' OR
    p_prior_seq IS NULL OR p_prior_seq<1 OR
    p_next_seq IS NULL OR p_next_seq<1
 THEN RETURN 'DENY_INVALID'; END IF;
 SELECT * INTO old_row FROM citadel_attestation_sequence_ci.floor
 WHERE registry_key=p_registry AND attestor_fingerprint=p_attestor FOR UPDATE;
 IF NOT FOUND THEN RETURN 'DENY_UNPINNED_ATTESTOR'; END IF;
 IF p_next_seq<old_row.sequence THEN RETURN 'DENY_SEQUENCE_ROLLBACK'; END IF;
 IF p_next_seq=old_row.sequence THEN
  IF p_next_hash=old_row.attestation_sha256 THEN RETURN 'UNCHANGED'; END IF;
  RETURN 'DENY_SEQUENCE_FORK';
 END IF;
 IF p_prior_seq<>old_row.sequence OR p_prior_hash<>old_row.attestation_sha256
 THEN RETURN 'DENY_STALE_PREDECESSOR'; END IF;
 IF p_next_seq<>old_row.sequence+1
 THEN RETURN 'DENY_SEQUENCE_GAP'; END IF;
 UPDATE citadel_attestation_sequence_ci.floor
 SET sequence=p_next_seq,attestation_sha256=p_next_hash,revision=old_row.revision+1
 WHERE registry_key=p_registry AND attestor_fingerprint=p_attestor;
 INSERT INTO citadel_attestation_sequence_ci.transitions VALUES(
 p_registry,p_attestor,old_row.revision+1,old_row.sequence,p_next_seq,
 old_row.attestation_sha256,p_next_hash);
 RETURN 'ADVANCED_EVIDENCE_ONLY';
END $fn$;
INSERT INTO citadel_attestation_sequence_ci.floor
 VALUES('citadel-draft',repeat('a',64),19,repeat('b',64),1);
REVOKE ALL ON SCHEMA citadel_attestation_sequence_ci FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA citadel_attestation_sequence_ci FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA citadel_attestation_sequence_ci FROM PUBLIC;
SQL
# Holder stages sequence 20 while concurrent loser attempts an incompatible
# successor from the same prior floor; PostgreSQL row lock serializes updates.
psql -X -qAt -v ON_ERROR_STOP=1 >"$tmp/holder.log" 2>&1 <<SQL &
BEGIN;
SELECT citadel_attestation_sequence_ci.advance(
 'citadel-draft',repeat('a',64),19,repeat('b',64),20,repeat('c',64));
\! touch "$tmp/locked"
SELECT pg_sleep(2);
COMMIT;
SQL
holder=$!
for i in $(seq 1 100); do
 [[ -e "$tmp/locked" ]] && break
 if ! kill -0 "$holder" 2>/dev/null; then cat "$tmp/holder.log" >&2; exit 1; fi
 sleep 0.02
done
[[ -e "$tmp/locked" ]] || { echo 'FAIL: concurrent floor lock not reached' >&2; exit 1; }
loser="$(psql -X -qAt -v ON_ERROR_STOP=1 -c \
 "SELECT citadel_attestation_sequence_ci.advance(
 'citadel-draft',repeat('a',64),19,repeat('b',64),21,repeat('d',64));")"
wait "$holder"
holder=''
grep -qx 'ADVANCED_EVIDENCE_ONLY' "$tmp/holder.log" ||
 { echo 'FAIL: first attestor predecessor not committed' >&2; cat "$tmp/holder.log" >&2; exit 1; }
[[ "$loser" == 'DENY_STALE_PREDECESSOR' ]] ||
 { echo "FAIL: stale concurrent attestation accepted: $loser" >&2; exit 1; }
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
DO $qa$
DECLARE v text;
BEGIN
 v:=citadel_attestation_sequence_ci.advance(
  'citadel-draft',repeat('a',64),19,repeat('b',64),19,repeat('b',64));
 IF v<>'DENY_SEQUENCE_ROLLBACK' THEN RAISE EXCEPTION 'rollback: %',v; END IF;
 v:=citadel_attestation_sequence_ci.advance(
  'citadel-draft',repeat('a',64),20,repeat('c',64),20,repeat('d',64));
 IF v<>'DENY_SEQUENCE_FORK' THEN RAISE EXCEPTION 'fork: %',v; END IF;
 v:=citadel_attestation_sequence_ci.advance(
  'citadel-draft',repeat('a',64),20,repeat('c',64),20,repeat('c',64));
 IF v<>'UNCHANGED' THEN RAISE EXCEPTION 'identical replay: %',v; END IF;
 v:=citadel_attestation_sequence_ci.advance(
  'citadel-draft',repeat('a',64),20,repeat('c',64),22,repeat('e',64));
 IF v<>'DENY_SEQUENCE_GAP' THEN RAISE EXCEPTION 'sequence gap: %',v; END IF;
 v:=citadel_attestation_sequence_ci.advance(
  'foreign-registry',repeat('a',64),20,repeat('c',64),21,repeat('d',64));
 IF v<>'DENY_UNPINNED_ATTESTOR' THEN RAISE EXCEPTION 'foreign registry: %',v; END IF;
 v:=citadel_attestation_sequence_ci.advance(
  'citadel-draft',repeat('f',64),20,repeat('c',64),21,repeat('d',64));
 IF v<>'DENY_UNPINNED_ATTESTOR' THEN RAISE EXCEPTION 'foreign signer: %',v; END IF;
 v:=citadel_attestation_sequence_ci.advance(
  'citadel-draft',repeat('a',64),20,repeat('c',64),21,repeat('g',64));
 IF v<>'DENY_INVALID' THEN RAISE EXCEPTION 'invalid digest: %',v; END IF;
 IF (SELECT count(*) FROM citadel_attestation_sequence_ci.transitions)<>1
 THEN RAISE EXCEPTION 'denials produced audit transitions'; END IF;
END $qa$;
BEGIN;
DO $qa$
BEGIN
 IF citadel_attestation_sequence_ci.advance(
  'citadel-draft',repeat('a',64),20,repeat('c',64),21,repeat('d',64))
 <>'ADVANCED_EVIDENCE_ONLY' THEN RAISE EXCEPTION 'staged successor'; END IF;
END $qa$;
ROLLBACK;
DO $qa$
BEGIN
 IF (SELECT sequence FROM citadel_attestation_sequence_ci.floor
 WHERE registry_key='citadel-draft')<>20 OR
 (SELECT count(*) FROM citadel_attestation_sequence_ci.transitions)<>1
 THEN RAISE EXCEPTION 'rolled-back successor leaked'; END IF;
 IF citadel_attestation_sequence_ci.advance(
  'citadel-draft',repeat('a',64),20,repeat('c',64),21,repeat('d',64))
 <>'ADVANCED_EVIDENCE_ONLY' THEN RAISE EXCEPTION 'retry after rollback'; END IF;
END $qa$;
SQL
snapshot="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SELECT f.sequence||'|'||f.revision||'|'||f.attestation_sha256||'|'||
 (SELECT count(*) FROM citadel_attestation_sequence_ci.transitions t
  WHERE t.registry_key=f.registry_key AND t.attestor_fingerprint=f.attestor_fingerprint)
 FROM citadel_attestation_sequence_ci.floor f
 WHERE registry_key='citadel-draft' AND attestor_fingerprint=repeat('a',64);
COMMIT;
SQL
)"
[[ "$snapshot" == "21|3|$(printf 'd%.0s' {1..64})|2" ]] ||
 { echo "FAIL: floor / transition readback does not match: $snapshot" >&2; exit 1; }
echo 'PASS: monotonic attestor sequence, same-sequence fork denial, stale CAS, concurrency and rollback; DRAFT/HOLD'
