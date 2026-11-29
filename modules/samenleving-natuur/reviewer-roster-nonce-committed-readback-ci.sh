#!/usr/bin/env bash
# Disposable PostgreSQL evidence readback test; never a production trust boundary.
set -euo pipefail
if [[ "$CITADEL_EPHEMERAL_CI_ONLY" != '1' ||
 "$PGHOST" != '127.0.0.1' || "$PGPORT" != '5432' ||
 "$PGDATABASE" != 'postgres' ]]; then
 echo 'DENY: test-only localhost PostgreSQL required' >&2; exit 64
fi
schema='citadel_nonce_readback_ci'
cleanup(){
 psql -X -q -v ON_ERROR_STOP=1 -c "DROP SCHEMA IF EXISTS $schema CASCADE" >/dev/null 2>&1 || true
}
trap cleanup EXIT
psql -X -v ON_ERROR_STOP=1 <<'SQL'
CREATE SCHEMA citadel_nonce_readback_ci;
CREATE TABLE citadel_nonce_readback_ci.committed_receipt (
 registry_key text NOT NULL,
 nonce_sha256 char(64) NOT NULL,
 reader_id text NOT NULL,
 epoch bigint NOT NULL CHECK (epoch>0),
 anchor_sha256 char(64) NOT NULL,
 evidence_sha256 char(64) NOT NULL,
 receipt_sha256 char(64) NOT NULL,
 transaction_sha256 char(64) NOT NULL,
 store_version bigint NOT NULL CHECK (store_version>0),
 commit_state text NOT NULL CHECK (commit_state='COMMITTED'),
 PRIMARY KEY (registry_key,nonce_sha256),
 UNIQUE(registry_key,receipt_sha256)
);
BEGIN;
INSERT INTO citadel_nonce_readback_ci.committed_receipt VALUES (
 'citadel-draft',repeat('a',64),'reader-east',8,repeat('b',64),
 repeat('c',64),repeat('d',64),repeat('e',64),15,'COMMITTED'
);
COMMIT;
SQL
# The insert ACK was intentionally discarded by the caller above.
# A DIFFERENT database session reads durable committed data in READ ONLY mode.
readback="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SELECT CASE WHEN count(*)=1 AND
 bool_and(reader_id='reader-east' AND epoch=8 AND
 anchor_sha256=repeat('b',64) AND evidence_sha256=repeat('c',64) AND
 receipt_sha256=repeat('d',64) AND transaction_sha256=repeat('e',64) AND
 store_version>=15 AND commit_state='COMMITTED')
 THEN 'MATCHING_COMMITTED_READBACK'
 ELSE 'DENY_STORAGE_CONFLICT' END
FROM citadel_nonce_readback_ci.committed_receipt
WHERE registry_key='citadel-draft' AND nonce_sha256=repeat('a',64);
COMMIT;
SQL
)"
[[ "$readback" == MATCHING_COMMITTED_READBACK ]] || {
 echo "FAIL: committed receipt not independently readable: $readback" >&2; exit 1
}
# Readback mismatches must never be interpreted as a committed proof.
psql -X -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
DO $test$
DECLARE matching integer;
BEGIN
 SELECT count(*) INTO matching
 FROM citadel_nonce_readback_ci.committed_receipt
 WHERE registry_key='citadel-draft' AND nonce_sha256=repeat('a',64)
 AND reader_id='reader-east' AND epoch=8 AND
 anchor_sha256=repeat('b',64) AND evidence_sha256=repeat('f',64) AND
 receipt_sha256=repeat('d',64) AND transaction_sha256=repeat('e',64)
 AND store_version>=15 AND commit_state='COMMITTED';
 IF matching<>0 THEN RAISE EXCEPTION 'FAIL: conflicting evidence accepted'; END IF;
 SELECT count(*) INTO matching
 FROM citadel_nonce_readback_ci.committed_receipt
 WHERE registry_key='citadel-draft' AND nonce_sha256=repeat('a',64)
 AND transaction_sha256=repeat('f',64);
 IF matching<>0 THEN RAISE EXCEPTION 'FAIL: conflicting transaction accepted'; END IF;
 SELECT count(*) INTO matching
 FROM citadel_nonce_readback_ci.committed_receipt
 WHERE registry_key='citadel-draft' AND nonce_sha256=repeat('f',64);
 IF matching<>0 THEN RAISE EXCEPTION 'FAIL: unknown nonce accepted'; END IF;
 SELECT count(*) INTO matching
 FROM citadel_nonce_readback_ci.committed_receipt
 WHERE registry_key='citadel-draft' AND nonce_sha256=repeat('a',64)
 AND store_version>=16;
 IF matching<>0 THEN RAISE EXCEPTION 'FAIL: stale store version accepted'; END IF;
END $test$;
ROLLBACK;
-- A speculative receipt must remain invisible on independent readback.
BEGIN;
INSERT INTO citadel_nonce_readback_ci.committed_receipt VALUES(
 'citadel-draft',repeat('1',64),'reader-east',9,repeat('2',64),
 repeat('3',64),repeat('4',64),repeat('5',64),16,'COMMITTED');
ROLLBACK;
SQL
rolled_back="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SELECT count(*) FROM citadel_nonce_readback_ci.committed_receipt
 WHERE registry_key='citadel-draft' AND nonce_sha256=repeat('1',64);
COMMIT;
SQL
)"
[[ "$rolled_back" == '0' ]] || { echo 'FAIL: rollback leaked receipt' >&2; exit 1; }
# READ ONLY transactions must not acquire mutation capability.
if psql -X -qAt -v ON_ERROR_STOP=1 >/dev/null 2>&1 <<'SQL'
BEGIN READ ONLY;
INSERT INTO citadel_nonce_readback_ci.committed_receipt VALUES (
 'citadel-draft',repeat('6',64),'reader-east',9,repeat('2',64),
 repeat('3',64),repeat('7',64),repeat('8',64),16,'COMMITTED');
SQL
then
 echo 'FAIL: read-only transaction unexpectedly accepted INSERT' >&2
 exit 1
fi
# Recheck by independent readback; no write must have survived.
mutation_count="$(psql -X -qAt -v ON_ERROR_STOP=1 -c \
 "SELECT count(*) FROM citadel_nonce_readback_ci.committed_receipt WHERE nonce_sha256=repeat('6',64)")"
[[ "$mutation_count" == '0' ]] || { echo 'FAIL: read-only session wrote receipt' >&2; exit 1; }
total="$(psql -X -qAt -v ON_ERROR_STOP=1 -c \
 "SELECT count(*) FROM citadel_nonce_readback_ci.committed_receipt")"
[[ "$total" == '1' ]] || { echo "FAIL: unexpected committed receipt count: $total" >&2; exit 1; }
echo 'PASS: committed receipt readback, missing row, mismatched claim and rollback; DRAFT/HOLD'
