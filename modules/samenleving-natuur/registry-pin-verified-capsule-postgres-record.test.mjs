import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign,verify,createPublicKey} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {SIGNED_NONCE_RECEIPT_SCHEMA as RECEIPT,computeNonceRecoveryReceiptDigest} from './registry-pin-signed-nonce-recovery-receipt.mjs';
import {NONCE_STORAGE_ATTESTATION_SCHEMA as STORAGE} from './registry-pin-nonce-commit-reconciliation.mjs';
import {DETACHED_KEY_ROSTER_SCHEMA as ROSTER} from './registry-pin-detached-key-roster.mjs';
import {inspectRosterBoundNonceCommit} from './registry-pin-roster-bound-nonce-commit.mjs';
import {SIGNED_FLOOR_READER_SCHEMA as SCHEMA} from './registry-pin-signed-checkpoint-floor-reader.mjs';
import {FLOOR_READER_CHALLENGE_SCHEMA as CHALLENGE} from './registry-pin-floor-reader-challenge.mjs';
import {SIGNED_NONCE_COMMIT_ATTESTATION_SCHEMA as ATTEST} from './registry-pin-signed-nonce-commit-attestation.mjs';
import {inspectThenAdvanceAttestationFloor} from './registry-pin-verified-attestation-floor-advance.mjs';
import {inspectThenMintReverifiedCasProof} from './registry-pin-issuer-reverified-cas-proof.mjs';
import {inspectThenIssueAndAdvanceAttestationFloor} from './registry-pin-verified-attestation-cas-proof-issuance.mjs';
import {inspectPinnedIsolatedCasCapsule as inspect} from './registry-pin-pinned-isolated-cas-capsule.mjs';
const signKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const storeKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const attacker=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const governor=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const fp=k=>createHash('sha256').update(k.publicKey.export({format:'der',type:'spki'})).digest('hex');
const jwk=k=>{const j=k.publicKey.export({format:'jwk'});return {kty:'EC',crv:'P-256',x:j.x,y:j.y};};
function fixture(){
 const receipt={schema:RECEIPT,registryKey:'citadel-draft',nonceSha256:'a'.repeat(64),
  readerId:'reader-east',epoch:8,anchorSha256:'b'.repeat(64),
  evidenceSha256:'c'.repeat(64),receiptSha256:'0'.repeat(64)};
 receipt.receiptSha256=computeNonceRecoveryReceiptDigest(receipt);
 const signerId='receipt-signer';
 const receiptSignature=sign('sha256',Buffer.concat([Buffer.from('PALACO-CITADEL-SIGNED-NONCE-RECOVERY-RECEIPT-V1\n'),
  Buffer.from(JSON.stringify({receipt,signerId}))]),signKey.privateKey).toString('base64url');
 const expectedReceipt={registryKey:receipt.registryKey,nonceSha256:receipt.nonceSha256,
  readerId:receipt.readerId,epoch:receipt.epoch,anchorSha256:receipt.anchorSha256,
  evidenceSha256:receipt.evidenceSha256};
 const snapshot={schema:STORAGE,registryKey:receipt.registryKey,nonceSha256:receipt.nonceSha256,
  readerId:receipt.readerId,epoch:receipt.epoch,anchorSha256:receipt.anchorSha256,
  evidenceSha256:receipt.evidenceSha256,receiptSha256:receipt.receiptSha256,
  transactionSha256:'d'.repeat(64),storeVersion:15,commitState:'COMMITTED'};
 const storeId='storage-one';
 const storageSignature=sign('sha256',Buffer.concat([
  Buffer.from('PALACO-CITADEL-NONCE-STORAGE-ATTESTATION-V1\n'),
  Buffer.from(JSON.stringify({snapshot,storeId}))]),storeKey.privateKey).toString('base64url');
 return {signedReceipt:{envelope:{receipt,signerId,signerPublicJwk:jwk(signKey),
    expectedSignerFingerprint:fp(signKey),signatureBase64Url:receiptSignature},
   expectedReceipt,expectedSignerId:signerId,expectedSignerFingerprint:fp(signKey)},
  storageAttestation:{snapshot,storeId,storePublicJwk:jwk(storeKey),
   expectedStoreFingerprint:fp(storeKey),signatureBase64Url:storageSignature},
  expectedStoreId:storeId,expectedStoreFingerprint:fp(storeKey),
  minimumStoreVersion:15,expectedTransactionSha256:'d'.repeat(64)};
}
function setup(){
 const reconciliation=fixture();
 const claim={schema:ROSTER,registryKey:'citadel-draft',generation:12,
  previousRosterSha256:'1'.repeat(64),activeSignerId:'storage-one',
  activeSignerFingerprint:fp(storeKey),revokedSignerFingerprints:[fp(attacker)]};
 const signatureBase64Url=sign('sha256',Buffer.concat([
  Buffer.from('PALACO-CITADEL-DETACHED-READER-KEY-ROSTER-V1\n'),
  Buffer.from(JSON.stringify(claim))]),governor.privateKey).toString('base64url');
 return {reconciliation,roster:{envelope:{claim,
  governorPublicJwk:jwk(governor),governorFingerprint:fp(governor),signatureBase64Url},
  expectedGovernorFingerprint:fp(governor),expectedRegistryKey:'citadel-draft',
  expectedGeneration:12,expectedPreviousRosterSha256:'1'.repeat(64),
  priorRevokedSignerFingerprints:[fp(attacker)]}};
}
const witness=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
function witnessed(){
 const rosterBoundCommit=setup();
 const bound=inspectRosterBoundNonceCommit(rosterBoundCommit);
 assert.equal(bound.verified,true);
 const checkpoint={registryKey:'citadel-draft',generation:12,
  rosterSha256:bound.rosterSha256,checkpointSequence:44};
 const witnessId='witness-east';
 const signatureBase64Url=sign('sha256',Buffer.concat([
  Buffer.from('PALACO-CITADEL-ROSTER-CHECKPOINT-WITNESS-V1\n'),
  Buffer.from(JSON.stringify({checkpoint,witnessId}))]),witness.privateKey).toString('base64url');
 return {rosterBoundCommit,checkpointEnvelope:{checkpoint,witnessId,
  witnessPublicJwk:jwk(witness),witnessFingerprint:fp(witness),signatureBase64Url},
  expectedWitnessId:witnessId,expectedWitnessFingerprint:fp(witness),
  minimumCheckpointSequence:44};
}
function setupBinding(){
 const witnessedCheckpoint=witnessed();
 const checkpoint=witnessedCheckpoint.checkpointEnvelope.checkpoint;
 return {witnessedCheckpoint,floorReadback:{
  registryKey:checkpoint.registryKey,checkpointSequence:44,
  rosterGeneration:checkpoint.generation,rosterSha256:checkpoint.rosterSha256,revision:7},
  expectedFloorRevision:7};
}
const readerKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const readerId='floor-reader-east',databaseRole='citadel_floor_reader';
function signed(){
 const checkpointBinding=setupBinding();
 const claim={schema:SCHEMA,floorReadback:{...checkpointBinding.floorReadback},
  readerId,databaseRole,authMode:'postgres-password-login'};
 const signatureBase64Url=sign('sha256',Buffer.concat([
  Buffer.from('PALACO-CITADEL-SIGNED-FLOOR-READER-V1\n'),
  Buffer.from(JSON.stringify(claim))]),readerKey.privateKey).toString('base64url');
 return {checkpointBinding,readerAttestation:{claim,
  readerPublicJwk:jwk(readerKey),readerFingerprint:fp(readerKey),signatureBase64Url},
  expectedReaderId:readerId,expectedReaderFingerprint:fp(readerKey),
  expectedDatabaseRole:databaseRole};
}
const challenger=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const nonce='f'.repeat(64);
function challenged(){
 const signedFloorReader=signed();
 const claim={schema:CHALLENGE,registryKey:'citadel-draft',
  requestNonceSha256:nonce,floorRevision:7,
  floorRosterSha256:signedFloorReader.checkpointBinding.floorReadback.rosterSha256,
  readerId, databaseRole,signedFloorReaderFingerprint:fp(readerKey)};
 const signatureBase64Url=sign('sha256',Buffer.concat([
  Buffer.from('PALACO-CITADEL-FLOOR-READER-CHALLENGE-V1\n'),
  Buffer.from(JSON.stringify(claim))]),challenger.privateKey).toString('base64url');
 return {signedFloorReader,challengeAttestation:{claim,signerPublicJwk:jwk(challenger),
  signerFingerprint:fp(challenger),signatureBase64Url},
  expectedRequestNonceSha256:nonce,expectedChallengeSignerFingerprint:fp(challenger)};
}
function evidence(){
 const signedChallenge=challenged(),c=signedChallenge.challengeAttestation.claim;
 const reader=signedChallenge.signedFloorReader;
 const readback=reader.checkpointBinding.floorReadback;
 const digest=createHash('sha256').update(
  Buffer.from('PALACO-CITADEL-VERIFIED-CHALLENGE-CONSUMPTION-V1\n'))
  .update(JSON.stringify(c)).digest('hex');
 const receipt={state:'CONSUMED_EVIDENCE_ONLY',nonceSha256:nonce,
  transactionId:221,readerFingerprint:fp(readerKey),challengeDigest:digest};
 const committedReadback={nonceSha256:nonce,registryKey:'citadel-draft',
  checkpointSequence:44,floorRevision:7,rosterSha256:readback.rosterSha256,
  readerFingerprint:fp(readerKey),challengeDigest:digest,transactionId:221};
 return {signedChallenge,receipt,committedReadback,expectedTransactionId:221};
}
const attestKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const attestId='commit-attestor-east';
const dig=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
function signedEvidence(){
 const commitEvidence=evidence();
 const claim={schema:ATTEST,registryKey:commitEvidence.committedReadback.registryKey,
  nonceSha256:commitEvidence.receipt.nonceSha256,
  transactionId:commitEvidence.expectedTransactionId,
  receiptSha256:dig(commitEvidence.receipt),
  committedRowSha256:dig(commitEvidence.committedReadback),
  attestorId:attestId,attestationSequence:19};
 const signatureBase64Url=sign('sha256',Buffer.concat([
  Buffer.from('PALACO-CITADEL-SIGNED-NONCE-COMMIT-ATTESTATION-V1\n'),
  Buffer.from(JSON.stringify(claim))]),attestKey.privateKey).toString('base64url');
 return {commitEvidence,attestation:{claim,attestorPublicJwk:jwk(attestKey),
  attestorFingerprint:fp(attestKey),signatureBase64Url},
  expectedAttestorId:attestId,expectedAttestorFingerprint:fp(attestKey),
  minimumAttestationSequence:19};
}
function advancing(){
 const signedAttestation=signedEvidence();
 const c=signedAttestation.attestation.claim;
 return {signedAttestation,floorSnapshot:{
  registryKey:c.registryKey,attestorFingerprint:fp(attestKey),
  sequence:18,attestationSha256:'b'.repeat(64),revision:3},
  expectedFloorRevision:3};
}
function issuerInput(){
 const x=advancing();
 let request;
 const v=inspectThenAdvanceAttestationFloor(x,r=>{request=r;return 'ADVANCED_EVIDENCE_ONLY';});
 assert.equal(v.floorAdvanced,true,JSON.stringify(v));
 return {...x,casRequest:{...request}};
}
const proof=()=> 'e'.repeat(64);
const ISSUER='modules/samenleving-natuur/registry-pin-isolated-cas-issuer-ci.mjs';
function child(x,env={}){
 const r=spawnSync(process.execPath,[ISSUER],{encoding:'utf8',timeout:15000,
  maxBuffer:1024*1024,input:JSON.stringify({schema:
   'palaco-citadel-isolated-cas-issuer-request-ci-v1',evidence:x}),
  env:{...process.env,CITADEL_EPHEMERAL_CI_ONLY:'1',
   CITADEL_ISOLATED_ISSUER_CI_ONLY:'1',...env}});
 assert.equal(r.status,0,r.stderr);
 return JSON.parse(r.stdout);
}
function deniedChild(x,reason){
 const result=child(x);assert.equal(result.state,'DENY',JSON.stringify(result));
 assert.equal(result.reason,reason);assert.equal(result.authorization,'DENY');
}

function pinned(){
 const x=issuerInput(),envelope=child(x);
 assert.equal(envelope.state,'ISSUED_EVIDENCE_ONLY');
 return {envelope,expectedIssuerFingerprint:envelope.capsule.issuerFingerprint,
  expectedCasRequest:{...x.casRequest}};
}
function accept(){
 const seen=new Set();
 return receipt=>{
  assert.ok(Object.isFrozen(receipt));
  if(seen.has(receipt.capsuleSha256))return 'DENY_REPLAY';
  seen.add(receipt.capsuleSha256);return 'RECORDED_EVIDENCE_ONLY';
 };
}
function reject(x,reason,guard=()=>{throw Error('MUST_NOT_RECORD');}){
 const result=inspect(x,guard);
 assert.equal(result.capsuleVerified,false,JSON.stringify(result));
 assert.equal(result.reason,reason);
 assert.equal(result.authorization,'DENY');
 assert.equal(result.executionAllowed,false);
}

if(process.env.CITADEL_EPHEMERAL_CI_ONLY==='1'){
 test('pinned signed capsule reaches authenticated PostgreSQL writer only after cryptographic validation',()=>{
  assert.equal(process.env.PGHOST,'127.0.0.1');
  assert.equal(process.env.PGPORT,'5432');
  assert.equal(process.env.PGDATABASE,'postgres');
  assert.equal(process.env.PGUSER,'postgres');
  const schema='citadel_verified_capsule_record_ci';
  const owner='citadel_verified_capsule_owner_ci';
  const writer='citadel_verified_capsule_writer_ci';
  const password=createHash('sha256').update(generateKeyPairSync('ec',{namedCurve:'prime256v1'})
   .privateKey.export({format:'der',type:'pkcs8'})).digest('hex');
  function sql(statement,user='postgres',pass){
   const run=spawnSync('psql',['-X','-qAt','-v','ON_ERROR_STOP=1'],{
    input:statement,encoding:'utf8',timeout:15000,
    env:{...process.env,PGUSER:user,...(pass?{PGPASSWORD:pass}:{})}});
   assert.equal(run.status,0,run.stderr);
   return run.stdout.trim();
  }
  function deniedSql(statement){
   const run=spawnSync('psql',['-X','-qAt','-v','ON_ERROR_STOP=1'],{
    input:statement,encoding:'utf8',timeout:15000,
    env:{...process.env,PGUSER:writer,PGPASSWORD:password}});
   assert.notEqual(run.status,0,'unauthorized SQL unexpectedly succeeded');
  }
  let installed=false;
  try{
   sql('CREATE ROLE '+owner+' NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE;'+
    'CREATE SCHEMA '+schema+' AUTHORIZATION '+owner+';'+
    'CREATE TABLE '+schema+'.receipts ('+
    'capsule_sha256 char(64) PRIMARY KEY,issuer_fingerprint char(64) NOT NULL,'+
    'registry_key text NOT NULL,next_sequence bigint NOT NULL CHECK(next_sequence>0),'+
    'next_attestation_sha256 char(64) NOT NULL,'+
    'UNIQUE(issuer_fingerprint,registry_key,next_sequence));'+
    'ALTER TABLE '+schema+'.receipts OWNER TO '+owner+';');
   installed=true;
   sql('CREATE FUNCTION '+schema+'.record_once('+
    'p_capsule text,p_issuer text,p_registry text,p_seq bigint,p_attestation text) '+
    'RETURNS text LANGUAGE plpgsql SECURITY DEFINER '+
    'SET search_path=pg_catalog,pg_temp AS $fn$ '+
    'DECLARE inserted text; BEGIN '+
    "IF p_capsule IS NULL OR p_capsule !~ '^[0-9a-f]{64}$' OR "+
    "p_issuer IS NULL OR p_issuer !~ '^[0-9a-f]{64}$' OR "+
    "p_registry IS NULL OR p_registry !~ '^[a-z0-9-]{3,80}$' OR "+
    'p_seq IS NULL OR p_seq<1 OR '+
    "p_attestation IS NULL OR p_attestation !~ '^[0-9a-f]{64}$' "+
    "THEN RETURN 'DENY_INVALID'; END IF; "+
    'INSERT INTO '+schema+'.receipts VALUES('+
    'p_capsule,p_issuer,p_registry,p_seq,p_attestation) '+
    'ON CONFLICT DO NOTHING RETURNING capsule_sha256 INTO inserted; '+
    "IF inserted IS NOT NULL THEN RETURN 'RECORDED_EVIDENCE_ONLY'; END IF; "+
    'IF EXISTS(SELECT 1 FROM '+schema+'.receipts WHERE capsule_sha256=p_capsule) '+
    "THEN RETURN 'DENY_REPLAY'; END IF; RETURN 'DENY_SEQUENCE_FORK'; "+
    'END $fn$;'+
    'ALTER FUNCTION '+schema+'.record_once(text,text,text,bigint,text) OWNER TO '+owner+';'+
    'REVOKE ALL ON SCHEMA '+schema+' FROM PUBLIC;'+
    'REVOKE ALL ON ALL TABLES IN SCHEMA '+schema+' FROM PUBLIC;'+
    'REVOKE ALL ON ALL FUNCTIONS IN SCHEMA '+schema+' FROM PUBLIC;'+
    "CREATE ROLE "+writer+" LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '"+password+"';"+
    'GRANT USAGE ON SCHEMA '+schema+' TO '+writer+';'+
    'GRANT EXECUTE ON FUNCTION '+schema+'.record_once(text,text,text,bigint,text) TO '+writer+';');
   deniedSql('SELECT * FROM '+schema+'.receipts;');
   deniedSql('UPDATE '+schema+'.receipts SET next_sequence=999;');
   deniedSql('SET ROLE '+owner+';');
   let called=0;
   const writerCallback=receipt=>{
    called++;
    assert.ok(Object.isFrozen(receipt));
    for(const value of [receipt.capsuleSha256,receipt.issuerFingerprint,
     receipt.nextAttestationSha256]) assert.match(value,/^[0-9a-f]{64}$/);
    assert.match(receipt.registryKey,/^[a-z0-9-]{3,80}$/);
    assert.ok(Number.isSafeInteger(receipt.nextSequence)&&receipt.nextSequence>0);
    return sql("SELECT "+schema+".record_once('"+receipt.capsuleSha256+"','"+
     receipt.issuerFingerprint+"','"+receipt.registryKey+"',"+
     receipt.nextSequence+",'"+receipt.nextAttestationSha256+"');",writer,password);
   };
   const genuine=pinned();
   const good=inspect(genuine,writerCallback);
   assert.equal(good.capsuleVerified,true,JSON.stringify(good));
   assert.equal(good.recorded,true);assert.equal(called,1);
   const replay=inspect(genuine,writerCallback);
   assert.equal(replay.capsuleVerified,false);
   assert.equal(replay.reason,'CAPSULE_REPLAY');assert.equal(called,2);
   const badSig=pinned();
   badSig.envelope.signatureBase64Url=
    sign('sha256',Buffer.from('forged'),attacker.privateKey).toString('base64url');
   assert.equal(inspect(badSig,writerCallback).reason,'INVALID_CAPSULE_SIGNATURE');
   assert.equal(called,2,'forged signature reached privileged writer');
   const altered=pinned();
   altered.envelope.capsule.proofMacSha256='f'.repeat(64);
   assert.equal(inspect(altered,writerCallback).reason,'INVALID_CAPSULE_SIGNATURE');
   assert.equal(called,2,'modified proof reached writer');
   const wrongPin=pinned();
   wrongPin.expectedIssuerFingerprint='f'.repeat(64);
   assert.equal(inspect(wrongPin,writerCallback).reason,'ISSUER_PIN_MISMATCH');
   assert.equal(called,2);
   const changedExpected=pinned();
   changedExpected.expectedCasRequest.nextSequence=900;
   assert.equal(inspect(changedExpected,writerCallback).reason,'CAS_REQUEST_MISMATCH');
   assert.equal(called,2);
   const independent=pinned();
   assert.equal(inspect(independent,writerCallback).capsuleVerified,true);
   assert.equal(called,3);
   const count=sql('BEGIN READ ONLY; SELECT count(*) FROM '+schema+'.receipts; COMMIT;');
   assert.equal(count,'2');
   assert.equal(good.authorization,'DENY');
   assert.equal(good.releaseAllowed,false);
  }finally{
   if(installed)sql('DROP SCHEMA IF EXISTS '+schema+' CASCADE;');
   sql('DROP ROLE IF EXISTS '+writer+';DROP ROLE IF EXISTS '+owner+';');
  }
 });
}
