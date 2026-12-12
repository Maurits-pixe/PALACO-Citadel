#!/usr/bin/env bash
# Disposable CI only: distinct authenticated PostgreSQL LOGIN with SELECT-only rights.
set -euo pipefail
if [[ "$CITADEL_EPHEMERAL_CI_ONLY" != 1 || "$PGHOST" != 127.0.0.1 ||
 "$PGPORT" != 5432 || "$PGDATABASE" != postgres || "$PGUSER" != postgres ]]; then
 echo 'DENY: disposable PostgreSQL CI admin only' >&2; exit 64
fi
role=citadel_login_reader_ci_role
tmp="$(mktemp -d)"
password=citadel_disposable_reader_qa_2026
cleanup(){
 psql -X -q -v ON_ERROR_STOP=1 <<'SQL' >/dev/null 2>&1 || true
DROP SCHEMA IF EXISTS citadel_login_reader_ci CASCADE;
DROP ROLE IF EXISTS citadel_login_reader_ci_role;
SQL
 rm -rf "$tmp"
}
trap cleanup EXIT
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE citadel_login_reader_ci_role LOGIN NOINHERIT NOSUPERUSER
 NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD 'citadel_disposable_reader_qa_2026';
CREATE SCHEMA citadel_login_reader_ci;
CREATE TABLE citadel_login_reader_ci.receipts(
 registry_key text NOT NULL,nonce_sha256 char(64) NOT NULL,
 reader_id text NOT NULL,epoch bigint NOT NULL,anchor_sha256 char(64) NOT NULL,
 evidence_sha256 char(64) NOT NULL,receipt_sha256 char(64) NOT NULL,
 transaction_sha256 char(64) NOT NULL,store_version bigint NOT NULL,
 commit_state text NOT NULL CHECK(commit_state='COMMITTED'),
 PRIMARY KEY(registry_key,nonce_sha256)
);
REVOKE ALL ON SCHEMA citadel_login_reader_ci FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA citadel_login_reader_ci FROM PUBLIC;
GRANT USAGE ON SCHEMA citadel_login_reader_ci TO citadel_login_reader_ci_role;
GRANT SELECT ON citadel_login_reader_ci.receipts TO citadel_login_reader_ci_role;
BEGIN;
INSERT INTO citadel_login_reader_ci.receipts VALUES(
 'citadel-draft',repeat('a',64),'reader-east',8,repeat('b',64),
 repeat('c',64),repeat('d',64),repeat('e',64),15,'COMMITTED');
COMMIT;
SQL
# New TCP login, no SET ROLE; no admin credential propagated.
reader(){
 env -u PGUSER -u PGPASSWORD PGUSER="$role" PGPASSWORD="$password" \
 psql -X -qAt -v ON_ERROR_STOP=1 "$@"
}
identity="$(reader -c \
 "SELECT session_user||'|'||current_user||'|'||
 CASE WHEN rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication THEN 'PRIVILEGED' ELSE 'UNPRIVILEGED' END
 FROM pg_roles WHERE rolname=current_user")"
[[ "$identity" == "$role|$role|UNPRIVILEGED" ]] || {
 echo "FAIL: reader LOGIN identity: $identity" >&2; exit 1
}
readback="$(reader <<'SQL'
BEGIN READ ONLY;
SELECT registry_key||'|'||nonce_sha256||'|'||reader_id||'|'||
 epoch::text||'|'||anchor_sha256||'|'||evidence_sha256||'|'||
 receipt_sha256||'|'||transaction_sha256||'|'||store_version::text||'|'||
 commit_state FROM citadel_login_reader_ci.receipts
 WHERE registry_key='citadel-draft' AND nonce_sha256=repeat('a',64);
COMMIT;
SQL
)"
expected="citadel-draft|$(printf 'a%.0s' {1..64})|reader-east|8|$(printf 'b%.0s' {1..64})|$(printf 'c%.0s' {1..64})|$(printf 'd%.0s' {1..64})|$(printf 'e%.0s' {1..64})|15|COMMITTED"
[[ "$readback" == "$expected" ]] || { echo 'FAIL: authenticated readback' >&2; exit 1; }
deny(){
 local name="$1" sql="$2"
 if reader -c "$sql" >/dev/null 2>&1; then
 echo "FAIL: reader allowed $name" >&2; exit 1
 fi
}
deny INSERT "INSERT INTO citadel_login_reader_ci.receipts VALUES ('citadel-draft',repeat('1',64),'reader-east',8,repeat('b',64),repeat('c',64),repeat('d',64),repeat('e',64),16,'COMMITTED');"
deny UPDATE "UPDATE citadel_login_reader_ci.receipts SET store_version=16 WHERE nonce_sha256=repeat('a',64);"
deny DELETE "DELETE FROM citadel_login_reader_ci.receipts WHERE nonce_sha256=repeat('a',64);"
deny TRUNCATE "TRUNCATE citadel_login_reader_ci.receipts;"
deny CREATE "CREATE TABLE citadel_login_reader_ci.forgery(x integer);"
deny ESCALATION "SET ROLE postgres;"
deny ALTER_ROLE "ALTER ROLE citadel_login_reader_ci_role SUPERUSER;"
deny PG_AUTHID "SELECT * FROM pg_authid;"
psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
INSERT INTO citadel_login_reader_ci.receipts VALUES(
 'citadel-draft',repeat('f',64),'reader-east',9,repeat('b',64),
 repeat('c',64),repeat('d',64),repeat('e',64),16,'COMMITTED');
ROLLBACK;
SQL
invariants="$(reader -c \
 "SELECT count(*)||'|'||COALESCE(max(store_version),0)||'|'||
 count(*) FILTER (WHERE nonce_sha256=repeat('f',64))
 FROM citadel_login_reader_ci.receipts")"
[[ "$invariants" == '1|15|0' ]] || { echo "FAIL: mutated receipt: $invariants" >&2; exit 1; }
if env -u PGUSER -u PGPASSWORD PGUSER="$role" PGPASSWORD=invalid_password \
 psql -X -qAt -v ON_ERROR_STOP=1 -c 'SELECT 1' >/dev/null 2>&1; then
 echo 'FAIL: invalid credential authenticated' >&2; exit 1
fi
# Authenticated row is now passed to a separate, DB-credential-free
# signer process. An independent verifier process compares the result
# with the original readback; both are synthetic CI identities.
reader <<'SQL' >"$tmp/receipt.json"
BEGIN READ ONLY;
SELECT row_to_json(r)::text FROM (
 SELECT registry_key AS "registryKey",nonce_sha256 AS "nonceSha256",
 reader_id AS "readerId",epoch,anchor_sha256 AS "anchorSha256",
 evidence_sha256 AS "evidenceSha256",receipt_sha256 AS "receiptSha256",
 transaction_sha256 AS "transactionSha256",store_version AS "storeVersion",
 commit_state AS "commitState"
 FROM citadel_login_reader_ci.receipts
 WHERE registry_key='citadel-draft' AND nonce_sha256=repeat('a',64)
) r;
COMMIT;
SQL
[[ "$(wc -l <"$tmp/receipt.json")" == 1 ]] || {
 echo 'FAIL: authenticated readback did not return exactly one row' >&2; exit 1
}
attestor='modules/samenleving-natuur/registry-pin-detached-readback-attestor-ci.mjs'
env -u PGUSER -u PGPASSWORD -u PGHOST -u PGPORT -u PGDATABASE \
 node "$attestor" sign <"$tmp/receipt.json" >"$tmp/attestation.json"
env -u PGUSER -u PGPASSWORD \
 node "$attestor" verify "$tmp/receipt.json" "$tmp/attestation.json"
# The signed statement cannot be replayed against conflicting committed data.
sed 's/"storeVersion":15/"storeVersion":16/' "$tmp/receipt.json" >"$tmp/forged-row.json"
if env -u PGUSER -u PGPASSWORD node "$attestor" verify \
 "$tmp/forged-row.json" "$tmp/attestation.json" >/dev/null 2>&1; then
 echo 'FAIL: detached verifier accepted a modified committed row' >&2; exit 1
fi
echo 'PASS: authenticated separate PostgreSQL LOGIN, detached signer and verifier, write and escalation denied; HOLD'
