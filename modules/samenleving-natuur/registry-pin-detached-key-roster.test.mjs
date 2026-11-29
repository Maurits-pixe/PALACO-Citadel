import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {DETACHED_KEY_ROSTER_SCHEMA as SCHEMA,
 inspectDetachedKeyRoster as inspect,computeDetachedRosterSha256 as hash} from './registry-pin-detached-key-roster.mjs';
const governor=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const attacker=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const fp=k=>createHash('sha256').update(k.publicKey.export({format:'der',type:'spki'})).digest('hex');
const jwk=k=>{const j=k.publicKey.export({format:'jwk'});return {kty:'EC',crv:'P-256',x:j.x,y:j.y};};
function fixture(){
 const prior='1'.repeat(64),next='2'.repeat(64);
 const claim={schema:SCHEMA,registryKey:'citadel-draft',generation:9,
  previousRosterSha256:'3'.repeat(64),activeSignerId:'storage-attestor',
  activeSignerFingerprint:next,revokedSignerFingerprints:[prior]};
 const signatureBase64Url=sign('sha256',Buffer.concat([
  Buffer.from('PALACO-CITADEL-DETACHED-READER-KEY-ROSTER-V1\n'),
  Buffer.from(JSON.stringify(claim))]),governor.privateKey).toString('base64url');
 return {envelope:{claim,governorPublicJwk:jwk(governor),
  governorFingerprint:fp(governor),signatureBase64Url},
  expectedGovernorFingerprint:fp(governor),expectedRegistryKey:'citadel-draft',
  expectedGeneration:9,expectedPreviousRosterSha256:'3'.repeat(64),
  priorRevokedSignerFingerprints:[prior]};
}
function deny(x,reason){
 const y=inspect(x);assert.equal(y.rosterValid,false,JSON.stringify(y));
 assert.equal(y.reason,reason);assert.equal(y.authorization,'DENY');
 assert.equal(y.stateChanged,false);assert.equal(y.executionAllowed,false);
}
test('pinned governor signs monotonic roster but does not grant authority',()=>{
 const y=inspect(fixture());assert.equal(y.rosterValid,true,JSON.stringify(y));
 assert.equal(y.generation,9);assert.equal(y.activeSignerFingerprint,'2'.repeat(64));
 assert.equal(y.authorization,'DENY');assert.equal(y.trust,'NOT_ESTABLISHED');
});
test('canonical hash is stable across separate signed claims',()=>{
 const a=fixture(),b=fixture();
 assert.equal(hash(a.envelope.claim),hash(b.envelope.claim));
});
test('old generation is denied even when signature is valid',()=>{
 const x=fixture();x.expectedGeneration=10;deny(x,'ROSTER_ROLLBACK_OR_FORK');
});
test('forked previous hash is rejected',()=>{
 const x=fixture();x.expectedPreviousRosterSha256='4'.repeat(64);
 deny(x,'ROSTER_ROLLBACK_OR_FORK');
});
test('registry substitution is rejected',()=>{
 const x=fixture();x.expectedRegistryKey='other-registry';
 deny(x,'ROSTER_ROLLBACK_OR_FORK');
});
test('revocation history must never shrink',()=>{
 const x=fixture();x.priorRevokedSignerFingerprints=['1'.repeat(64),'4'.repeat(64)];
 deny(x,'REVOCATION_ROLLBACK');
});
test('active signer cannot already be revoked',()=>{
 const x=fixture();x.envelope.claim.activeSignerFingerprint='1'.repeat(64);
 deny(x,'INVALID_KEY_ROSTER');
});
test('duplicate revocation entries cannot inflate roster',()=>{
 const x=fixture();x.envelope.claim.revokedSignerFingerprints.push('1'.repeat(64));
 deny(x,'INVALID_KEY_ROSTER');
});
test('unsorted revocation entries are noncanonical',()=>{
 const x=fixture();x.envelope.claim.revokedSignerFingerprints=['4'.repeat(64),'1'.repeat(64)];
 deny(x,'INVALID_KEY_ROSTER');
});
test('signer key substitution is rejected',()=>{
 const x=fixture();x.envelope.governorPublicJwk=jwk(attacker);
 deny(x,'GOVERNOR_KEY_SUBSTITUTION');
});
test('trusted governor pin cannot be substituted',()=>{
 const x=fixture();x.expectedGovernorFingerprint='5'.repeat(64);
 deny(x,'GOVERNOR_PIN_MISMATCH');
});
test('forged signature rejected',()=>{
 const x=fixture();x.envelope.signatureBase64Url=
 sign('sha256',Buffer.from('bad'),attacker.privateKey).toString('base64url');
 deny(x,'INVALID_ROSTER_SIGNATURE');
});
test('signed claim tampering rejected',()=>{
 const x=fixture();x.envelope.claim.activeSignerId='replacement-attestor';
 deny(x,'INVALID_ROSTER_SIGNATURE');
});
test('extra fields and accessor injection are rejected without invocation',()=>{
 const x=fixture();let reads=0;
 Object.defineProperty(x.envelope.claim,'generation',{get(){reads++;throw Error('trap');}});
 deny(x,'INVALID_KEY_ROSTER');assert.equal(reads,0);
 deny({...fixture(),[Symbol('extra')]:true},'INVALID_KEY_ROSTER');
});
