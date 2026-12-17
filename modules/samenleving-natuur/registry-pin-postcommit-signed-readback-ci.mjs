#!/usr/bin/env node
// Disposable local PostgreSQL CI: read-after-commit attestation evidence only.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {SIGNED_NONCE_RECEIPT_SCHEMA,computeNonceRecoveryReceiptDigest} from './registry-pin-signed-nonce-recovery-receipt.mjs';
import {NONCE_STORAGE_ATTESTATION_SCHEMA,inspectNonceCommitReconciliation} from './registry-pin-nonce-commit-reconciliation.mjs';
if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1'||
 process.env.PGHOST!=='127.0.0.1'||process.env.PGPORT!=='5432'||
 process.env.PGDATABASE!=='postgres')throw Error('DENY: disposable PostgreSQL CI only');
const schema='citadel_postcommit_attestation_ci';
function db(sql){
 const result=spawnSync('psql',['-X','-qAt','-v','ON_ERROR_STOP=1'],{
  input:sql,encoding:'utf8',timeout:15000});
 if(result.status!==0)throw Error('PostgreSQL failure: '+(result.stderr||result.error||result.status));
 return result.stdout.trim();
}
const signer=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const storeKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const attacker=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const fingerprint=k=>createHash('sha256').update(k.publicKey.export({format:'der',type:'spki'})).digest('hex');
const jwk=k=>{const j=k.publicKey.export({format:'jwk'});return {kty:'EC',crv:'P-256',x:j.x,y:j.y};};
const signDomain=(domain,data,key)=>sign('sha256',Buffer.concat([Buffer.from(domain),Buffer.from(JSON.stringify(data))]),key.privateKey).toString('base64url');
const nonce='a'.repeat(64),anchor='b'.repeat(64),evidence='c'.repeat(64),tx='d'.repeat(64);
const receipt={schema:SIGNED_NONCE_RECEIPT_SCHEMA,registryKey:'citadel-draft',nonceSha256:nonce,
 readerId:'reader-east',epoch:8,anchorSha256:anchor,evidenceSha256:evidence,receiptSha256:'0'.repeat(64)};
receipt.receiptSha256=computeNonceRecoveryReceiptDigest(receipt);
const signerId='receipt-signer',storeId='storage-reader';
const signedReceipt={envelope:{receipt,signerId,signerPublicJwk:jwk(signer),
 expectedSignerFingerprint:fingerprint(signer),
 signatureBase64Url:signDomain('PALACO-CITADEL-SIGNED-NONCE-RECOVERY-RECEIPT-V1\n',{receipt,signerId},signer)},
 expectedReceipt:{registryKey:receipt.registryKey,nonceSha256:nonce,readerId:receipt.readerId,
 epoch:8,anchorSha256:anchor,evidenceSha256:evidence},
 expectedSignerId:signerId,expectedSignerFingerprint:fingerprint(signer)};
const clone=object=>structuredClone(object);
function attest(snapshot){
 return {signedReceipt,storageAttestation:{snapshot,storeId,
  storePublicJwk:jwk(storeKey),expectedStoreFingerprint:fingerprint(storeKey),
  signatureBase64Url:signDomain('PALACO-CITADEL-NONCE-STORAGE-ATTESTATION-V1\n',{snapshot,storeId},storeKey)},
  expectedStoreId:storeId,expectedStoreFingerprint:fingerprint(storeKey),
  minimumStoreVersion:15,expectedTransactionSha256:tx};
}
function reject(input,reason){
 const result=inspectNonceCommitReconciliation(input);
 assert.equal(result.reconciled,false,JSON.stringify(result));
 assert.equal(result.reason,reason);
 assert.equal(result.authorization,'DENY');
 assert.equal(result.stateChanged,false);
}
let created=false;
try{
 db('CREATE SCHEMA '+schema+';');
 created=true;
 db('CREATE TABLE '+schema+'.receipts ('+
 'registry_key text NOT NULL,nonce_sha256 char(64) NOT NULL,reader_id text NOT NULL,'+
 'epoch bigint NOT NULL,anchor_sha256 char(64) NOT NULL,evidence_sha256 char(64) NOT NULL,'+
 'receipt_sha256 char(64) NOT NULL,transaction_sha256 char(64) NOT NULL,'+
 'store_version bigint NOT NULL,commit_state text NOT NULL,'+
 'PRIMARY KEY(registry_key,nonce_sha256));');
 // An uncommitted receipt cannot produce a signed COMMITTED observation.
 db("BEGIN; INSERT INTO "+schema+".receipts VALUES ('citadel-draft','"+'f'.repeat(64)+
 "','reader-east',8,'"+anchor+"','"+evidence+"','"+receipt.receiptSha256+
 "','"+tx+"',15,'COMMITTED'); ROLLBACK;");
 const absent=db("BEGIN READ ONLY; SELECT count(*) FROM "+schema+
 ".receipts WHERE nonce_sha256='"+'f'.repeat(64)+"'; COMMIT;");
 assert.equal(absent,'0','rolled-back receipt cannot be attested as committed');
 // Store fixture commit is a separate psql process, before signing starts.
 db("BEGIN; INSERT INTO "+schema+".receipts VALUES ('citadel-draft','"+nonce+
 "','reader-east',8,'"+anchor+"','"+evidence+"','"+receipt.receiptSha256+
 "','"+tx+"',15,'COMMITTED'); COMMIT;");
 const raw=db("BEGIN READ ONLY; SELECT row_to_json(r)::text FROM (SELECT "+
 "registry_key AS \"registryKey\",nonce_sha256 AS \"nonceSha256\","+
 "reader_id AS \"readerId\",epoch,anchor_sha256 AS \"anchorSha256\","+
 "evidence_sha256 AS \"evidenceSha256\",receipt_sha256 AS \"receiptSha256\","+
 "transaction_sha256 AS \"transactionSha256\",store_version AS \"storeVersion\","+
 "commit_state AS \"commitState\" FROM "+schema+
 ".receipts WHERE registry_key='citadel-draft' AND nonce_sha256='"+nonce+
 "') r; COMMIT;");
 assert.ok(raw,'post-commit readback must return a row');
 const dbRow=JSON.parse(raw);
 const snapshot={schema:NONCE_STORAGE_ATTESTATION_SCHEMA,...dbRow};
 // The signed attestation is formed from the read-back result, not the insert payload.
 const fresh=attest(snapshot);
 const valid=inspectNonceCommitReconciliation(fresh);
 assert.equal(valid.reconciled,true,JSON.stringify(valid));
 assert.equal(valid.authorization,'DENY');
 assert.equal(valid.trust,'NOT_ESTABLISHED');
 assert.equal(valid.stateChanged,false);
 // Signed contradictions must be refused even if signer holds a valid key.
 const conflicting=clone(snapshot);conflicting.evidenceSha256='e'.repeat(64);
 reject(attest(conflicting),'SIGNED_STORAGE_RECEIPT_CONFLICT');
 const pending=clone(snapshot);pending.commitState='PENDING';
 reject(attest(pending),'NO_COMMITTED_STORAGE_RECEIPT');
 const missingTx=clone(snapshot);missingTx.transactionSha256='e'.repeat(64);
 reject(attest(missingTx),'TRANSACTION_PIN_MISMATCH');
 const stale=attest(snapshot);stale.minimumStoreVersion=16;
 reject(stale,'STALE_STORE_VERSION');
 const forged=attest(snapshot);
 forged.storageAttestation.signatureBase64Url=signDomain('UNRELATED\n',{snapshot},attacker);
 reject(forged,'INVALID_STORAGE_SIGNATURE');
 const keyed=attest(snapshot);
 keyed.storageAttestation.storePublicJwk=jwk(attacker);
 reject(keyed,'STORAGE_KEY_SUBSTITUTION');
 const tampered=attest(snapshot);
 tampered.storageAttestation.snapshot.storeVersion=16;
 reject(tampered,'INVALID_STORAGE_SIGNATURE');
 const finalCount=db('BEGIN READ ONLY; SELECT count(*) FROM '+schema+'.receipts; COMMIT;');
 assert.equal(finalCount,'1','inspections must not mutate persisted receipt');
 console.log('PASS: post-commit read-only storage readback, signed attestation and contradiction denials; HOLD');
}finally{
 if(created)db('DROP SCHEMA IF EXISTS '+schema+' CASCADE;');
}
