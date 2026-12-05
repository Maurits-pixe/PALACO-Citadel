import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {inspectSignedAnchorObservation as inspect,ANCHOR_OBSERVATION_SCHEMA as SCHEMA} from './registry-pin-signed-anchor-observation.mjs';
const signer=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const attacker=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const fingerprint=k=>createHash('sha256').update(k.publicKey.export({format:'der',type:'spki'})).digest('hex');
const jwk=k=>{const j=k.publicKey.export({format:'jwk'});return {kty:'EC',crv:'P-256',x:j.x,y:j.y};};
const domain=Buffer.from('PALACO-CITADEL-ANCHOR-OBSERVATION-V1\n');
const observation=()=>({schema:SCHEMA,registryKey:'citadel-draft',
 epoch:8,anchorSha256:'a'.repeat(64),nonceSha256:'b'.repeat(64),
 observedAtUtc:'2026-11-25T06:00:00.000Z',expiresAtUtc:'2026-11-25T06:01:00.000Z'});
function fixture(){
 const o=observation(),readerId='anchor-reader-one';
 const signatureBase64Url=sign('sha256',Buffer.concat([domain,
  Buffer.from(JSON.stringify({observation:o,readerId}))]),signer.privateKey).toString('base64url');
 return {envelope:{observation:o,readerId,readerPublicJwk:jwk(signer),
  expectedReaderFingerprint:fingerprint(signer),signatureBase64Url},
  expectedRegistryKey:o.registryKey,expectedEpoch:o.epoch,expectedAnchorSha256:o.anchorSha256,
  expectedNonceSha256:o.nonceSha256,expectedReaderId:readerId,
  expectedReaderFingerprint:fingerprint(signer),nowUtc:'2026-11-25T06:00:30.000Z',maxAgeMs:60000};
}
function denied(x,reason){const out=inspect(x);assert.equal(out.observationValid,false,JSON.stringify(out));
 assert.equal(out.reason,reason);assert.equal(out.authorization,'DENY');assert.equal(out.stateChanged,false);}
test('matching nonce-bound signed anchor is inspection only',()=>{
 const out=inspect(fixture());assert.equal(out.observationValid,true,JSON.stringify(out));
 assert.equal(out.observedEpoch,8);assert.equal(out.trust,'NOT_ESTABLISHED');
 assert.equal(out.authorization,'DENY');assert.equal(out.executionAllowed,false);
});
test('old nonce replay denied',()=>{const x=fixture();x.expectedNonceSha256='c'.repeat(64);denied(x,'NONCE_MISMATCH');});
test('old anchor hash rejected',()=>{const x=fixture();x.expectedAnchorSha256='c'.repeat(64);denied(x,'ANCHOR_CONFLICT');});
test('higher epoch is not automatically accepted',()=>{const x=fixture();x.expectedEpoch=9;denied(x,'ANCHOR_CONFLICT');});
test('expired observation denied',()=>{const x=fixture();x.nowUtc='2026-11-25T06:01:00.000Z';denied(x,'EXPIRED_OBSERVATION');});
test('future observation denied',()=>{const x=fixture();x.nowUtc='2026-11-25T05:59:59.999Z';denied(x,'FUTURE_OBSERVATION');});
test('excessive validity window denied',()=>{const x=fixture();x.maxAgeMs=1000;denied(x,'EXPIRED_OBSERVATION');});
test('reader identity substitution denied',()=>{const x=fixture();x.expectedReaderId='other-reader';denied(x,'READER_PIN_MISMATCH');});
test('reader key substitution denied',()=>{const x=fixture();x.envelope.readerPublicJwk=jwk(attacker);denied(x,'READER_KEY_SUBSTITUTION');});
test('forged signature denied',()=>{const x=fixture();x.envelope.signatureBase64Url=sign('sha256',Buffer.from('other'),attacker.privateKey).toString('base64url');denied(x,'INVALID_OBSERVATION_SIGNATURE');});
test('changed signed timestamp denied',()=>{const x=fixture();x.envelope.observation.observedAtUtc='2026-11-25T06:00:01.000Z';denied(x,'INVALID_OBSERVATION_SIGNATURE');});
test('malformed dates fail closed',()=>{const x=fixture();x.nowUtc='2026-11-25T06:00:30Z';denied(x,'INVALID_TIME');});
test('accessors and symbols rejected without invocation',()=>{
 denied({},'INVALID_INPUT');const x=fixture();let n=0;
 Object.defineProperty(x.envelope,'readerId',{get(){n++;throw Error('getter');}});
 denied(x,'INVALID_OBSERVATION');assert.equal(n,0);
 denied({...fixture(),[Symbol('extra')]:true},'INVALID_INPUT');
});


test('signed anchor reader rejects trailing DER bytes even with adjusted outer length',()=>{
 const x=fixture();
 // Fixed short DER ensures the mutation stays inside the 72-byte size limit.
 // Both INTEGERs are positive and minimal, but the sequence has an extra byte.
 const changed=Buffer.from([0x30,0x07,0x02,0x01,0x01,0x02,0x01,0x01,0x00]);
 assert.ok(changed.length<=72);
 x.envelope.signatureBase64Url=changed.toString('base64url');
 denied(x,'INVALID_SIGNATURE_ENCODING');
});

test('signed anchor reader rejects noncanonical DER INTEGER tags',()=>{
 const x=fixture();
 const der=Buffer.from(x.envelope.signatureBase64Url,'base64url');
 assert.equal(der[2],0x02);
 der[2]=0x03;
 x.envelope.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_SIGNATURE_ENCODING');
});

test('signed anchor reader rejects DER sequence-length disagreement',()=>{
 const x=fixture();
 const der=Buffer.from(x.envelope.signatureBase64Url,'base64url');
 assert.equal(der[1],der.length-2);
 der[1]-=1;
 x.envelope.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_SIGNATURE_ENCODING');
});


test('verified signed anchor observation and unresolved trust gates are immutable',()=>{
 const out=inspect(fixture());
 assert.equal(out.observationValid,true,JSON.stringify(out));
 assert.equal(Object.isFrozen(out),true);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
 assert.throws(()=>{out.authorization='ALLOW';},TypeError);
 assert.throws(()=>{out.executionAllowed=true;},TypeError);
 assert.throws(()=>{out.observedEpoch=999;},TypeError);
 assert.throws(()=>{out.unresolvedGates.pop();},TypeError);
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
 assert.equal(out.observedEpoch,8);
 assert.equal(out.unresolvedGates.length,7);
});

test('rejected signed anchor observation cannot be rewritten as authorized',()=>{
 const x=fixture();x.expectedNonceSha256='c'.repeat(64);
 const out=inspect(x);
 assert.equal(out.reason,'NONCE_MISMATCH');
 assert.equal(Object.isFrozen(out),true);
 assert.throws(()=>{out.observationValid=true;},TypeError);
 assert.throws(()=>{out.authorization='ALLOW';},TypeError);
 assert.throws(()=>{out.releaseAllowed=true;},TypeError);
 assert.throws(()=>{out.reason='AUTHORIZED';},TypeError);
 assert.equal(out.observationValid,false);
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
});


const noncanonicalCoordinate = canonical => {
 const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
 const last=alphabet.indexOf(canonical.at(-1));
 assert.ok(last>=0);
 const altered=canonical.slice(0,-1)+alphabet[last^1];
 assert.notEqual(altered,canonical);
 assert.deepEqual(Buffer.from(altered,'base64url'),Buffer.from(canonical,'base64url'));
 return altered;
};

test('P-256 reader x coordinate rejects noncanonical base64url trailing bits',()=>{
 const x=fixture();
 x.envelope.readerPublicJwk.x=noncanonicalCoordinate(x.envelope.readerPublicJwk.x);
 denied(x,'INVALID_OBSERVATION');
});

test('P-256 reader y coordinate rejects noncanonical base64url trailing bits',()=>{
 const x=fixture();
 x.envelope.readerPublicJwk.y=noncanonicalCoordinate(x.envelope.readerPublicJwk.y);
 denied(x,'INVALID_OBSERVATION');
});

test('canonical reader coordinates still verify despite strict JWK transport gate',()=>{
 const x=fixture();
 assert.equal(Buffer.from(x.envelope.readerPublicJwk.x,'base64url').toString('base64url'),x.envelope.readerPublicJwk.x);
 assert.equal(Buffer.from(x.envelope.readerPublicJwk.y,'base64url').toString('base64url'),x.envelope.readerPublicJwk.y);
 const out=inspect(x);
 assert.equal(out.observationValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
});


test('P-256 reader x coordinate at the field prime fails before key import',()=>{
 const x=fixture();
 const prime=Buffer.from('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff','hex');
 x.envelope.readerPublicJwk.x=prime.toString('base64url');
 denied(x,'INVALID_OBSERVATION');
});

test('P-256 reader y coordinate at the field prime fails before key import',()=>{
 const x=fixture();
 const prime=Buffer.from('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff','hex');
 x.envelope.readerPublicJwk.y=prime.toString('base64url');
 denied(x,'INVALID_OBSERVATION');
});

test('in-field P-256 reader point outside the curve is rejected before key import',()=>{
 const x=fixture();
 const zero=Buffer.alloc(32).toString('base64url');
 x.envelope.readerPublicJwk.x=zero;
 x.envelope.readerPublicJwk.y=zero;
 denied(x,'INVALID_OBSERVATION');
});

test('authentic reader public point still verifies after affine point preflight',()=>{
 const x=fixture();
 const out=inspect(x);
 assert.equal(out.observationValid,true,JSON.stringify(out));
 assert.equal(out.trust,'NOT_ESTABLISHED');
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
 assert.equal(out.releaseAllowed,false);
});


test('malformed reader signature rejects before valid but substituted key import',()=>{
 const x=fixture();
 x.envelope.readerPublicJwk=jwk(attacker);
 const der=Buffer.from(x.envelope.signatureBase64Url,'base64url');
 der[2]=0x03;
 x.envelope.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_SIGNATURE_ENCODING');
});

test('valid signature with substituted reader key still fails fingerprint binding',()=>{
 const x=fixture();
 x.envelope.readerPublicJwk=jwk(attacker);
 denied(x,'READER_KEY_SUBSTITUTION');
});

test('valid reader signature remains DENY-only after transport-first verification',()=>{
 const out=inspect(fixture());
 assert.equal(out.observationValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out),true);
});


test('oversized base64url reader signature is rejected at the bounded input gate',()=>{
 const x=fixture();
 x.envelope.signatureBase64Url='A'.repeat(97);
 denied(x,'INVALID_OBSERVATION');
});

test('zero ECDSA r scalar is rejected by canonical reader signature parser',()=>{
 const x=fixture();
 const der=Buffer.from(x.envelope.signatureBase64Url,'base64url');
 assert.equal(der[2],0x02);
 const rLength=der[3];
 assert.ok(rLength>=1&&rLength<=33);
 der.fill(0,4,4+rLength);
 x.envelope.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_SIGNATURE_ENCODING');
});

test('redundant leading zero in ECDSA r scalar is rejected',()=>{
 const x=fixture();
 // Fully formed DER but r=1 is redundantly encoded as 00 01.
 const der=Buffer.from([0x30,0x07,0x02,0x02,0x00,0x01,0x02,0x01,0x01]);
 x.envelope.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_SIGNATURE_ENCODING');
});


test('invalid DER is rejected before mathematically invalid P-256 reader point',()=>{
 const x=fixture();
 const zero=Buffer.alloc(32).toString('base64url');
 x.envelope.readerPublicJwk.x=zero;
 x.envelope.readerPublicJwk.y=zero;
 const der=Buffer.from(x.envelope.signatureBase64Url,'base64url');
 der[2]=0x03;
 x.envelope.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_SIGNATURE_ENCODING');
});

test('well-formed DER with off-curve reader point is still rejected',()=>{
 const x=fixture();
 const zero=Buffer.alloc(32).toString('base64url');
 x.envelope.readerPublicJwk.x=zero;
 x.envelope.readerPublicJwk.y=zero;
 denied(x,'INVALID_OBSERVATION');
});

test('invalid DER preflight takes priority over out-of-field coordinates',()=>{
 const x=fixture();
 const prime=Buffer.from('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff','hex');
 x.envelope.readerPublicJwk.x=prime.toString('base64url');
 const der=Buffer.from(x.envelope.signatureBase64Url,'base64url');
 der[2]=0x03;
 x.envelope.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_SIGNATURE_ENCODING');
});


test('reader signature encoded beyond 72 DER bytes fails at envelope boundary',()=>{
 const x=fixture();
 const oversized=Buffer.concat([
  Buffer.from([0x30,0x47,0x02,0x21,0x00]),
  Buffer.alloc(32,0x01),Buffer.from([0x02,0x21,0x00]),
  Buffer.alloc(32,0x01),Buffer.from([0x00])
 ]);
 assert.equal(oversized.length,73);
 x.envelope.signatureBase64Url=oversized.toString('base64url');
 assert.equal(x.envelope.signatureBase64Url.length,98);
 denied(x,'INVALID_OBSERVATION');
});

test('zero ECDSA s scalar is rejected before reader key import',()=>{
 const x=fixture();
 const der=Buffer.from([0x30,0x06,0x02,0x01,0x01,0x02,0x01,0x00]);
 x.envelope.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_SIGNATURE_ENCODING');
});

test('P-256 ECDSA r equal to group order is rejected',()=>{
 const x=fixture();
 const n=Buffer.from('ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551','hex');
 const der=Buffer.concat([Buffer.from([0x30,0x26,0x02,0x21,0x00]),n,
  Buffer.from([0x02,0x01,0x01])]);
 assert.equal(der[1],der.length-2);
 x.envelope.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_SIGNATURE_ENCODING');
});


test('reader identity mismatch precedes off-curve P-256 point arithmetic',()=>{
 const x=fixture();
 x.expectedReaderId='different-reader';
 x.envelope.readerPublicJwk.x=Buffer.alloc(32).toString('base64url');
 x.envelope.readerPublicJwk.y=Buffer.alloc(32).toString('base64url');
 denied(x,'READER_PIN_MISMATCH');
});

test('nonce mismatch precedes off-curve reader point arithmetic',()=>{
 const x=fixture();
 x.expectedNonceSha256='c'.repeat(64);
 x.envelope.readerPublicJwk.x=Buffer.alloc(32).toString('base64url');
 x.envelope.readerPublicJwk.y=Buffer.alloc(32).toString('base64url');
 denied(x,'NONCE_MISMATCH');
});

test('expired observation precedes off-curve reader point arithmetic',()=>{
 const x=fixture();
 x.nowUtc='2026-11-25T06:01:00.000Z';
 x.envelope.readerPublicJwk.x=Buffer.alloc(32).toString('base64url');
 x.envelope.readerPublicJwk.y=Buffer.alloc(32).toString('base64url');
 denied(x,'EXPIRED_OBSERVATION');
});

test('malformed DER still fails before reader pin mismatch',()=>{
 const x=fixture();
 x.expectedReaderId='different-reader';
 const der=Buffer.from(x.envelope.signatureBase64Url,'base64url');
 der[2]=0x03;
 x.envelope.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_SIGNATURE_ENCODING');
});


test('malformed DER does not enumerate hostile reader JWK object',()=>{
 const x=fixture();
 let jwkEnumerations=0;
 x.envelope.readerPublicJwk=new Proxy(jwk(attacker),{
  ownKeys(){jwkEnumerations++;throw Error('reader JWK must not be inspected');}
 });
 const der=Buffer.from(x.envelope.signatureBase64Url,'base64url');
 der[2]=0x03;
 x.envelope.signatureBase64Url=der.toString('base64url');
 denied(x,'INVALID_SIGNATURE_ENCODING');
 assert.equal(jwkEnumerations,0);
});

test('oversized reader signature rejects without touching hostile JWK',()=>{
 const x=fixture();
 let jwkEnumerations=0;
 x.envelope.readerPublicJwk=new Proxy(jwk(attacker),{
  ownKeys(){jwkEnumerations++;throw Error('signature size must preflight JWK');}
 });
 x.envelope.signatureBase64Url='A'.repeat(97);
 denied(x,'INVALID_OBSERVATION');
 assert.equal(jwkEnumerations,0);
});

test('reader JWK indexed field accessor fails closed without invocation after valid DER',()=>{
 const x=fixture();
 let reads=0;
 Object.defineProperty(x.envelope.readerPublicJwk,'x',{get(){
  reads++;throw Error('JWK getters must not run');
 }});
 denied(x,'INVALID_OBSERVATION');
 assert.equal(reads,0);
});

test('canonical signed reader observation still succeeds with deferred key inspection',()=>{
 const out=inspect(fixture());
 assert.equal(out.observationValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
});
