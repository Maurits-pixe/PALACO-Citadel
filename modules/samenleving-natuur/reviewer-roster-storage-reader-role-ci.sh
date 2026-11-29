#!/usr/bin/env bash
# Disposable PostgreSQL proof of SELECT-only storage-reader permissions.
set -euo pipefail
if [[ "$CITADEL_EPHEMERAL_CI_ONLY" != "1" ||
 "$PGHOST" != "127.0.0.1" || "$PGPORT" != "5432" ||
 "$PGDATABASE" != "postgres" || "$PGUSER" != "postgres" ]]; then
 echo 'DENY: temporary PostgreSQL CI admin required' >&2; exit 64
fi
schema='citadel_storage_reader_ci'
role='citadel_storage_reader_ci_role'
cleanup() {
 psql -X -q -v ON_ERROR_STOP=1 <<'SQL' >/dev/null 2>&1 || true
DROP SCHEMA IF EXISTS citadel_storage_reader_ci CASCADE;
DROP ROLE IF EXISTS citadel_storage_reader_ci_role;
SQL
}
trap cleanup EXIT
psql -X -v ON_ERROR_STOP=1 <<'SQL'
CREATE SCHEMA citadel_storage_reader_ci;
CREATE TABLE citadel_storage_reader_ci.receipts(
 registry_key text NOT NULL, nonce_sha256 char(64) NOT NULL,
 reader_id text NOT NULL, epoch bigint NOT NULL CHECK(epoch>0),
 anchor_sha256 char(64) NOT NULL, evidence_sha256 char(64) NOT NULL,
 receipt_sha256 char(64) NOT NULL, transaction_sha256 char(64) NOT NULL,
 store_version bigint NOT NULL CHECK(store_version>0),
 commit_state text NOT NULL CHECK(commit_state='COMMITTED'),
 PRIMARY KEY(registry_key,nonce_sha256)
);
REVOKE ALL ON SCHEMA citadel_storage_reader_ci FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA citadel_storage_reader_ci FROM PUBLIC;
CREATE ROLE citadel_storage_reader_ci_role NOLOGIN NOINHERIT;
GRANT USAGE ON SCHEMA citadel_storage_reader_ci TO citadel_storage_reader_ci_role;
GRANT SELECT ON citadel_storage_reader_ci.receipts TO citadel_storage_reader_ci_role;
BEGIN;
INSERT INTO citadel_storage_reader_ci.receipts VALUES(
 'citadel-draft',repeat('a',64),'reader-east',8,repeat('b',64),
 repeat('c',64),repeat('d',64),repeat('e',64),15,'COMMITTED');
COMMIT;
SQL
# A separate PostgreSQL process uses an explicitly reduced database role.
# SET LOCAL ROLE tests permissions; it does NOT independently authenticate a
# different host/identity or confer cryptographic independence.
readback="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SET LOCAL ROLE citadel_storage_reader_ci_role;
SELECT registry_key||'|'||nonce_sha256||'|'||reader_id||'|'||
 epoch::text||'|'||anchor_sha256||'|'||evidence_sha256||'|'||
 receipt_sha256||'|'||transaction_sha256||'|'||store_version::text||'|'||
 commit_state FROM citadel_storage_reader_ci.receipts
 WHERE registry_key='citadel-draft' AND nonce_sha256=repeat('a',64);
COMMIT;
SQL
)"
expected="citadel-draft|$(printf 'a%.0s' {1..64})|reader-east|8|$(printf 'b%.0s' {1..64})|$(printf 'c%.0s' {1..64})|$(printf 'd%.0s' {1..64})|$(printf 'e%.0s' {1..64})|15|COMMITTED"
[[ "$readback" == "$expected" ]] || {
 echo 'FAIL: reduced-role committed readback incorrect' >&2; exit 1
}
deny_sql() {
 local description="$1" query="$2"
 if psql -X -q -v ON_ERROR_STOP=1 >/dev/null 2>&1 <<SQL
BEGIN;
SET LOCAL ROLE citadel_storage_reader_ci_role;
$query
SQL
 then
  echo "FAIL: reader was allowed $description" >&2; exit 1
 fi
}
deny_sql INSERT "INSERT INTO citadel_storage_reader_ci.receipts VALUES(
 'citadel-draft',repeat('1',64),'reader-east',9,repeat('2',64),
 repeat('3',64),repeat('4',64),repeat('5',64),16,'COMMITTED');"
deny_sql UPDATE "UPDATE citadel_storage_reader_ci.receipts SET store_version=99
 WHERE nonce_sha256=repeat('a',64);"
deny_sql DELETE "DELETE FROM citadel_storage_reader_ci.receipts
 WHERE nonce_sha256=repeat('a',64);"
deny_sql TRUNCATE "TRUNCATE citadel_storage_reader_ci.receipts;"
deny_sql "SCHEMA CREATE" "CREATE TABLE citadel_storage_reader_ci.forgery(x int);"
# SET ROLE from the CI admin session is not an authentication test:
# PostgreSQL checks the session user's privileges, not a new login.
count="$(psql -X -qAt -v ON_ERROR_STOP=1 -c \
 "SELECT count(*) FROM citadel_storage_reader_ci.receipts WHERE
  store_version=15 AND nonce_sha256=repeat('a',64)")"
[[ "$count" == '1' ]] || { echo 'FAIL: readonly attempts modified data' >&2; exit 1; }
# Readback cannot promote a rolled-back or absent receipt.
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
INSERT INTO citadel_storage_reader_ci.receipts VALUES(
 'citadel-draft',repeat('f',64),'reader-east',9,repeat('b',64),
 repeat('c',64),repeat('d',64),repeat('e',64),16,'COMMITTED');
ROLLBACK;
SQL
missing="$(psql -X -qAt -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SET LOCAL ROLE citadel_storage_reader_ci_role;
SELECT count(*) FROM citadel_storage_reader_ci.receipts
 WHERE nonce_sha256=repeat('f',64);
COMMIT;
SQL
)"
[[ "$missing" == '0' ]] || { echo 'FAIL: reader observed rolled-back receipt' >&2; exit 1; }
echo 'PASS: reduced PostgreSQL role can read committed receipts but cannot write; DRAFT/HOLD'
