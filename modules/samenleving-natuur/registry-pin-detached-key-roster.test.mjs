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


test('roster rejects revocation proxy before reading any index',()=>{
 const x=fixture();const revocations=x.envelope.claim.revokedSignerFingerprints;
 let reads=0;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(revocations,{
  getOwnPropertyDescriptor(target,key){
   if(key==='0')reads++;
   return Reflect.getOwnPropertyDescriptor(target,key);
  }
 });
 const result=inspect(x);
 assert.equal(result.rosterValid,false,JSON.stringify(result));
 assert.equal(result.authorization,'DENY');
 assert.equal(reads,0);
});

test('roster never executes revoked fingerprint index getter',()=>{
 const x=fixture();let calls=0;
 Object.defineProperty(x.envelope.claim.revokedSignerFingerprints,'0',{get(){
  calls++;throw Error('hostile revoked signer getter');
 }});
 deny(x,'INVALID_KEY_ROSTER');
 assert.equal(calls,0);
});

test('roster never executes prior revocation index getter',()=>{
 const x=fixture();let calls=0;
 Object.defineProperty(x.priorRevokedSignerFingerprints,'0',{get(){
  calls++;throw Error('hostile prior revocation getter');
 }});
 deny(x,'INVALID_KEY_ROSTER');
 assert.equal(calls,0);
});

test('roster rejects sparse or custom-property revocation arrays',()=>{
 const sparse=fixture();
 delete sparse.envelope.claim.revokedSignerFingerprints[0];
 deny(sparse,'INVALID_KEY_ROSTER');
 const extra=fixture();
 extra.envelope.claim.revokedSignerFingerprints.untrusted='shadow';
 deny(extra,'INVALID_KEY_ROSTER');
});

test('changing revocation proxy is rejected before snapshot',()=>{
 const x=fixture();const originals=x.envelope.claim.revokedSignerFingerprints;
 let reads=0;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(originals,{
  getOwnPropertyDescriptor(target,key){
   const desc=Reflect.getOwnPropertyDescriptor(target,key);
   if(key==='0'){
    reads++;
    return {...desc,value:reads===1?'4'.repeat(64):desc.value};
   }
   return desc;
  }
 });
 const out=inspect(x);
 assert.equal(out.rosterValid,false,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
 assert.equal(reads,0);
});


test('invalid governor DER is rejected before hostile JWK enumeration',()=>{
 const x=fixture();let calls=0;
 x.envelope.governorPublicJwk=new Proxy(jwk(attacker),{
  ownKeys(){calls++;throw Error('governor JWK must not be inspected');}
 });
 const der=Buffer.from(x.envelope.signatureBase64Url,'base64url');
 assert.equal(der[2],0x02);
 der[2]=0x03;
 x.envelope.signatureBase64Url=der.toString('base64url');
 deny(x,'INVALID_ROSTER_SIGNATURE_ENCODING');
 assert.equal(calls,0);
});

test('zero ECDSA governor scalar fails DER preflight',()=>{
 const x=fixture();
 x.envelope.signatureBase64Url=
  Buffer.from([0x30,0x06,0x02,0x01,0x00,0x02,0x01,0x01]).toString('base64url');
 deny(x,'INVALID_ROSTER_SIGNATURE_ENCODING');
});

test('nonminimal governor DER INTEGER fails preflight',()=>{
 const x=fixture();
 x.envelope.signatureBase64Url=
  Buffer.from([0x30,0x07,0x02,0x02,0x00,0x01,0x02,0x01,0x01]).toString('base64url');
 deny(x,'INVALID_ROSTER_SIGNATURE_ENCODING');
});

test('oversized governor signature short circuits hostile JWK',()=>{
 const x=fixture();let calls=0;
 x.envelope.governorPublicJwk=new Proxy(jwk(attacker),{
  ownKeys(){calls++;throw Error('oversize signature preflight');}
 });
 x.envelope.signatureBase64Url='A'.repeat(97);
 deny(x,'INVALID_ROSTER_SIGNATURE_ENCODING');
 assert.equal(calls,0);
});

test('governor key accessor is rejected without execution after signature preflight',()=>{
 const x=fixture();let calls=0;
 Object.defineProperty(x.envelope.governorPublicJwk,'x',{get(){
  calls++;throw Error('governor key getter');
 }});
 deny(x,'GOVERNOR_KEY_SUBSTITUTION');
 assert.equal(calls,0);
});

test('noncanonical governor coordinate aliases are denied',()=>{
 const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
 for(const coordinate of ['x','y']){
  const x=fixture(),key=x.envelope.governorPublicJwk;
  const last=alphabet.indexOf(key[coordinate].at(-1));
  assert.ok(last>=0&&last%4===0);
  const alias=key[coordinate].slice(0,-1)+alphabet[last+1];
  assert.deepEqual(Buffer.from(alias,'base64url'),Buffer.from(key[coordinate],'base64url'));
  key[coordinate]=alias;
  deny(x,'GOVERNOR_KEY_SUBSTITUTION');
 }
});

test('roster success and denial objects are immutable DENY-only evidence',()=>{
 const valid=inspect(fixture());
 assert.equal(valid.rosterValid,true,JSON.stringify(valid));
 assert.equal(Object.isFrozen(valid),true);
 assert.equal(Object.isFrozen(valid.revokedSignerFingerprints),true);
 assert.equal(Object.isFrozen(valid.unresolvedGates),true);
 assert.throws(()=>{valid.authorization='ALLOW';},TypeError);
 assert.throws(()=>{valid.revokedSignerFingerprints.push('f'.repeat(64));},TypeError);
 const invalid=fixture();invalid.expectedGeneration=10;
 const out=inspect(invalid);
 assert.equal(out.rosterValid,false);
 assert.equal(Object.isFrozen(out),true);
 assert.throws(()=>{out.authorization='ALLOW';},TypeError);
 assert.equal(out.releaseAllowed,false);
});


test('governor P-256 zero point is rejected before JWK import',()=>{
 const x=fixture();
 x.envelope.governorPublicJwk.x=Buffer.alloc(32).toString('base64url');
 x.envelope.governorPublicJwk.y=Buffer.alloc(32).toString('base64url');
 deny(x,'GOVERNOR_KEY_SUBSTITUTION');
});

test('governor P-256 x coordinate equal to field prime is rejected',()=>{
 const x=fixture();
 const prime=Buffer.from('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff','hex');
 assert.equal(prime.length,32);
 x.envelope.governorPublicJwk.x=prime.toString('base64url');
 deny(x,'GOVERNOR_KEY_SUBSTITUTION');
});

test('governor P-256 y coordinate equal to field prime is rejected',()=>{
 const x=fixture();
 const prime=Buffer.from('ffffffff00000001000000000000000000000000ffffffffffffffffffffffff','hex');
 x.envelope.governorPublicJwk.y=prime.toString('base64url');
 deny(x,'GOVERNOR_KEY_SUBSTITUTION');
});

test('governor P-256 off-curve near-zero point is rejected',()=>{
 const x=fixture();
 const y=Buffer.alloc(32);y[31]=1;
 x.envelope.governorPublicJwk.x=Buffer.alloc(32).toString('base64url');
 x.envelope.governorPublicJwk.y=y.toString('base64url');
 deny(x,'GOVERNOR_KEY_SUBSTITUTION');
});

test('authentic governor P-256 point remains immutable DENY-only evidence',()=>{
 const out=inspect(fixture());
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.trust,'NOT_ESTABLISHED');
 assert.equal(out.executionAllowed,false);
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out),true);
 assert.equal(Object.isFrozen(out.revokedSignerFingerprints),true);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
});


test('standalone roster digest rejects revocation proxy without reading indices',()=>{
 const x=fixture(),claim=x.envelope.claim,original=claim.revokedSignerFingerprints;
 let reads=0;
 claim.revokedSignerFingerprints=new Proxy(original,{
  getOwnPropertyDescriptor(target,key){
   if(key==='0')reads++;
   return Reflect.getOwnPropertyDescriptor(target,key);
  }
 });
 assert.equal(hash(claim),null);
 assert.equal(reads,0);
});

test('standalone roster digest never executes revocation index getter',()=>{
 const x=fixture();let calls=0;
 Object.defineProperty(x.envelope.claim.revokedSignerFingerprints,'0',{get(){
  calls++;throw Error('untrusted revocation getter');
 }});
 assert.equal(hash(x.envelope.claim),null);
 assert.equal(calls,0);
});

test('standalone roster digest rejects sparse and extra-property arrays',()=>{
 const x=fixture();
 delete x.envelope.claim.revokedSignerFingerprints[0];
 assert.equal(hash(x.envelope.claim),null);
 const y=fixture();
 y.envelope.claim.revokedSignerFingerprints.shadow='unexpected';
 assert.equal(hash(y.envelope.claim),null);
});

test('standalone roster digest rejects changing proxy before snapshot',()=>{
 const x=fixture(),source=x.envelope.claim.revokedSignerFingerprints;
 let reads=0;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(source,{
  getOwnPropertyDescriptor(target,key){
   const descriptor=Reflect.getOwnPropertyDescriptor(target,key);
   if(key==='0'){
    reads++;
    return {...descriptor,value:reads===1?'4'.repeat(64):descriptor.value};
   }
   return descriptor;
  }
 });
 assert.equal(hash(x.envelope.claim),null);
 assert.equal(reads,0);
});

test('standalone roster digest rejects proxy without executing ownKeys',()=>{
 const x=fixture();let calls=0;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(
  x.envelope.claim.revokedSignerFingerprints,{
   ownKeys(){calls++;throw Error('hostile list keys');}
  });
 assert.equal(hash(x.envelope.claim),null);
 assert.equal(calls,0);
});


test('roster rejects proxy before array length get trap',()=>{
 const x=fixture();let calls=0;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(
  x.envelope.claim.revokedSignerFingerprints,{
   get(target,key,receiver){
    if(key==='length'){calls++;throw Error('hostile array length getter');}
    return Reflect.get(target,key,receiver);
   }
  });
 const out=inspect(x);
 assert.equal(out.rosterValid,false,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(calls,0);
});

test('roster rejects proxy with forged length without reading it',()=>{
 const x=fixture();let calls=0;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(
  x.envelope.claim.revokedSignerFingerprints,{
   get(target,key,receiver){
    if(key==='length'){calls++;return 0;}
    return Reflect.get(target,key,receiver);
   }
  });
 const out=inspect(x);
 assert.equal(out.rosterValid,false,JSON.stringify(out));
 assert.equal(out.releaseAllowed,false);
 assert.equal(calls,0);
});

test('standalone digest rejects proxy before reading length',()=>{
 const x=fixture();let calls=0;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(
  x.envelope.claim.revokedSignerFingerprints,{
   get(target,key,receiver){
    if(key==='length'){calls++;throw Error('hostile hash array length getter');}
    return Reflect.get(target,key,receiver);
   }
  });
 assert.equal(hash(x.envelope.claim),null);
 assert.equal(calls,0);
});

test('roster rejects proxy without executing length descriptor or get',()=>{
 const x=fixture();let gets=0,descriptors=0;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(
  x.envelope.claim.revokedSignerFingerprints,{
   get(target,key,receiver){
    if(key==='length'){gets++;throw Error('unexpected get');}
    return Reflect.get(target,key,receiver);
   },
   getOwnPropertyDescriptor(target,key){
    if(key==='length'){descriptors++;throw Error('hostile descriptor');}
    return Reflect.getOwnPropertyDescriptor(target,key);
   }
  });
 const out=inspect(x);
 assert.equal(out.rosterValid,false,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
 assert.equal(gets,0);
 assert.equal(descriptors,0);
});

test('standalone digest rejects proxy without executing length descriptor',()=>{
 const x=fixture();let gets=0,descriptors=0;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(
  x.envelope.claim.revokedSignerFingerprints,{
   get(target,key,receiver){
    if(key==='length'){gets++;throw Error('unexpected get');}
    return Reflect.get(target,key,receiver);
   },
   getOwnPropertyDescriptor(target,key){
    if(key==='length'){descriptors++;throw Error('hostile descriptor');}
    return Reflect.getOwnPropertyDescriptor(target,key);
   }
  });
 assert.equal(hash(x.envelope.claim),null);
 assert.equal(gets,0);
 assert.equal(descriptors,0);
});


test('prior revocation history rejects duplicate fingerprints',()=>{
 const x=fixture();x.priorRevokedSignerFingerprints=['1'.repeat(64),'1'.repeat(64)];
 deny(x,'INVALID_KEY_ROSTER');
});

test('prior revocation history rejects descending fingerprints',()=>{
 const x=fixture();x.priorRevokedSignerFingerprints=['4'.repeat(64),'1'.repeat(64)];
 deny(x,'INVALID_KEY_ROSTER');
});

test('prior revocation history rejects nonadjacent duplicates',()=>{
 const x=fixture();
 x.priorRevokedSignerFingerprints=['1'.repeat(64),'4'.repeat(64),'1'.repeat(64)];
 deny(x,'INVALID_KEY_ROSTER');
});

test('canonical prior revocation history preserves rollback denial',()=>{
 const x=fixture();x.priorRevokedSignerFingerprints=['1'.repeat(64),'4'.repeat(64)];
 deny(x,'REVOCATION_ROLLBACK');
});

test('canonical prior revocation history preserves immutable evidence-only result',()=>{
 const out=inspect(fixture());
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.trust,'NOT_ESTABLISHED');
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out),true);
 assert.equal(Object.isFrozen(out.revokedSignerFingerprints),true);
});


test('roster rejects proxy ownKeys replacing revoked index with shadow name',()=>{
 const x=fixture(),array=x.envelope.claim.revokedSignerFingerprints;
 let descriptorReads=0;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(array,{
  ownKeys(){return ['length','shadow'];},
  getOwnPropertyDescriptor(target,key){
   if(key==='0')descriptorReads++;
   return Reflect.getOwnPropertyDescriptor(target,key);
  }
 });
 deny(x,'INVALID_KEY_ROSTER');
 assert.equal(descriptorReads,0);
});

test('standalone digest rejects revocation index substitution in ownKeys',()=>{
 const x=fixture(),array=x.envelope.claim.revokedSignerFingerprints;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(array,{
  ownKeys(){return ['length','shadow'];}
 });
 assert.equal(hash(x.envelope.claim),null);
});

test('roster rejects a proxy symbol substituted for a revoked array index',()=>{
 const x=fixture(),array=x.envelope.claim.revokedSignerFingerprints;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(array,{
  ownKeys(){return ['length',Symbol('hidden-index')];}
 });
 deny(x,'INVALID_KEY_ROSTER');
});

test('roster rejects an out-of-range index substituted for an existing index',()=>{
 const x=fixture(),array=x.envelope.claim.revokedSignerFingerprints;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(array,{
  ownKeys(){return ['length','12'];}
 });
 deny(x,'INVALID_KEY_ROSTER');
});

test('roster rejects proxy even with exact ownKeys in alternate order',()=>{
 const x=fixture(),array=x.envelope.claim.revokedSignerFingerprints;let calls=0;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(array,{
  ownKeys(){calls++;return ['length','0'];}
 });
 const out=inspect(x);
 assert.equal(out.rosterValid,false,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);assert.equal(calls,0);
 assert.equal(hash(x.envelope.claim),null);
});


test('governor root cannot also be active storage signer',()=>{
 const x=fixture();
 x.envelope.claim.activeSignerFingerprint=x.expectedGovernorFingerprint;
 deny(x,'NON_DISTINCT_GOVERNOR_SIGNER_KEY');
});

test('same governor and active signer is denied before hostile JWK access',()=>{
 const x=fixture();let calls=0;
 x.envelope.claim.activeSignerFingerprint=x.expectedGovernorFingerprint;
 x.envelope.governorPublicJwk=new Proxy(x.envelope.governorPublicJwk,{
  ownKeys(){calls++;throw Error('governor key must not be inspected');}
 });
 deny(x,'NON_DISTINCT_GOVERNOR_SIGNER_KEY');
 assert.equal(calls,0);
});

test('separate governor and active storage signer preserve evidence-only verdict',()=>{
 const x=fixture();
 assert.notEqual(x.envelope.claim.activeSignerFingerprint,x.expectedGovernorFingerprint);
 const result=inspect(x);
 assert.equal(result.rosterValid,true,JSON.stringify(result));
 assert.equal(result.authorization,'DENY');
 assert.equal(result.releaseAllowed,false);
 assert.equal(Object.isFrozen(result),true);
});

test('governor key substitution remains independently denied',()=>{
 const x=fixture();
 x.envelope.governorPublicJwk=jwk(attacker);
 deny(x,'GOVERNOR_KEY_SUBSTITUTION');
});


test('governor root cannot appear in revoked storage signer history',()=>{
 const x=fixture();
 x.envelope.claim.revokedSignerFingerprints.push(x.expectedGovernorFingerprint);
 x.envelope.claim.revokedSignerFingerprints.sort();
 deny(x,'NON_DISTINCT_GOVERNOR_SIGNER_KEY');
});

test('governor root cannot appear in pinned predecessor storage history',()=>{
 const x=fixture();
 x.priorRevokedSignerFingerprints.push(x.expectedGovernorFingerprint);
 x.priorRevokedSignerFingerprints.sort();
 deny(x,'NON_DISTINCT_GOVERNOR_SIGNER_KEY');
});

test('historical governor and storage key collision rejects before JWK inspection',()=>{
 const x=fixture();let calls=0;
 x.envelope.claim.revokedSignerFingerprints.push(x.expectedGovernorFingerprint);
 x.envelope.claim.revokedSignerFingerprints.sort();
 x.envelope.governorPublicJwk=new Proxy(x.envelope.governorPublicJwk,{
  ownKeys(){calls++;throw Error('governor key must not be inspected');}
 });
 deny(x,'NON_DISTINCT_GOVERNOR_SIGNER_KEY');
 assert.equal(calls,0);
});

test('separate historical signer keys preserve immutable DENY-only evidence',()=>{
 const x=fixture();
 assert.equal(x.envelope.claim.revokedSignerFingerprints.includes(x.expectedGovernorFingerprint),false);
 assert.equal(x.priorRevokedSignerFingerprints.includes(x.expectedGovernorFingerprint),false);
 const out=inspect(x);
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
 assert.equal(Object.isFrozen(out),true);
 assert.equal(Object.isFrozen(out.revokedSignerFingerprints),true);
});

test('inspection does not call inherited Array.prototype.push when snapshotting revocations',()=>{
 const x=fixture();let calls=0,out;
 const original=Array.prototype.push;
 try{
  Array.prototype.push=function(){calls++;throw Error('mutable push forbidden');};
  out=inspect(x);
 }finally{Array.prototype.push=original;}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.deepEqual(out.revokedSignerFingerprints,['1'.repeat(64)]);
});

test('standalone digest remains stable without inherited array push',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 let calls=0,actual;
 const original=Array.prototype.push;
 try{
  Array.prototype.push=function(){calls++;throw Error('mutable push forbidden');};
  actual=hash(x.envelope.claim);
 }finally{Array.prototype.push=original;}
 assert.equal(calls,0);
 assert.equal(actual,expected);
});

test('inspection does not call poisoned array iterator during evidence copy',()=>{
 const x=fixture();let calls=0,out;
 const original=Object.getOwnPropertyDescriptor(Array.prototype,Symbol.iterator);
 try{
  Object.defineProperty(Array.prototype,Symbol.iterator,{configurable:true,
   writable:true,value(){calls++;throw Error('mutable iterator forbidden');}});
  out=inspect(x);
 }finally{Object.defineProperty(Array.prototype,Symbol.iterator,original);}
 // Node crypto/runtime may consult the global iterator internally; the
 // verifier must still return valid immutable evidence without trusting it.
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.deepEqual(out.revokedSignerFingerprints,['1'.repeat(64)]);
 assert.equal(Object.isFrozen(out.revokedSignerFingerprints),true);
});

test('standalone roster digest does not require array iterator',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const original=Object.getOwnPropertyDescriptor(Array.prototype,Symbol.iterator);
 let calls=0,actual;
 try{
  Object.defineProperty(Array.prototype,Symbol.iterator,{configurable:true,
   writable:true,value(){calls++;throw Error('mutable iterator forbidden');}});
  actual=hash(x.envelope.claim);
 }finally{Object.defineProperty(Array.prototype,Symbol.iterator,original);}
 assert.equal(actual,expected);
});

test('canonical revocation duplicate remains denied without Set iteration',()=>{
 const x=fixture();x.envelope.claim.revokedSignerFingerprints=['1'.repeat(64),'1'.repeat(64)];
 deny(x,'INVALID_KEY_ROSTER');
});

test('roster rejects revocation rollback even with polluted array predicate methods',()=>{
 const x=fixture();x.priorRevokedSignerFingerprints=['1'.repeat(64),'4'.repeat(64)];
 const original={every:Array.prototype.every,some:Array.prototype.some,
  includes:Array.prototype.includes};
 let result;
 try{
  for(const name of ['every','some','includes']){
   Object.defineProperty(Array.prototype,name,{configurable:true,writable:true,
    value(){throw Error('polluted '+name);}});
  }
  result=inspect(x);
 }finally{
  for(const name of ['every','some','includes'])
   Object.defineProperty(Array.prototype,name,{configurable:true,writable:true,
    value:original[name]});
 }
 assert.equal(result.rosterValid,false,JSON.stringify(result));
 assert.equal(result.reason,'REVOCATION_ROLLBACK');
 assert.equal(result.authorization,'DENY');
});

test('roster canonical digest remains stable under polluted array predicates',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const original={every:Array.prototype.every,some:Array.prototype.some,
  includes:Array.prototype.includes};
 let actual;
 try{
  for(const name of ['every','some','includes'])
   Object.defineProperty(Array.prototype,name,{configurable:true,writable:true,
    value(){throw Error('polluted '+name);}});
  actual=hash(x.envelope.claim);
 }finally{
  for(const name of ['every','some','includes'])
   Object.defineProperty(Array.prototype,name,{configurable:true,writable:true,
    value:original[name]});
 }
 assert.equal(actual,expected);
});

test('signed roster inspection ignores inherited Object.prototype.toJSON',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const previous=Object.getOwnPropertyDescriptor(Object.prototype,'toJSON');
 let calls=0,out,actual;
 try{
  Object.defineProperty(Object.prototype,'toJSON',{configurable:true,
   value(){calls++;throw Error('hostile object serializer');}});
  out=inspect(x);
  actual=hash(x.envelope.claim);
 }finally{
  if(previous)Object.defineProperty(Object.prototype,'toJSON',previous);
  else delete Object.prototype.toJSON;
 }
 assert.equal(calls,0);
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(actual,expected);
});

test('signed roster inspection ignores inherited Array.prototype.toJSON',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const previous=Object.getOwnPropertyDescriptor(Array.prototype,'toJSON');
 let calls=0,out,actual;
 try{
  Object.defineProperty(Array.prototype,'toJSON',{configurable:true,
   value(){calls++;throw Error('hostile revocation serializer');}});
  out=inspect(x);
  actual=hash(x.envelope.claim);
 }finally{
  if(previous)Object.defineProperty(Array.prototype,'toJSON',previous);
  else delete Array.prototype.toJSON;
 }
 assert.equal(calls,0);
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(actual,expected);
});

test('canonical roster digest retains the original JSON wire representation',()=>{
 const x=fixture(),claim=x.envelope.claim;
 const wire=JSON.stringify(claim);
 const expected=createHash('sha256')
  .update(Buffer.from('PALACO-CITADEL-DETACHED-READER-KEY-ROSTER-V1\n'))
  .update(wire).digest('hex');
 assert.equal(hash(claim),expected);
});

test('valid signed roster and canonical digest do not require mutable RegExp.test',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const saved=Object.getOwnPropertyDescriptor(RegExp.prototype,'test');
 let out,actual;
 try{
  Object.defineProperty(RegExp.prototype,'test',{configurable:true,writable:true,
   value(){throw Error('hostile regular expression method');}});
  out=inspect(x);
  actual=hash(x.envelope.claim);
 }finally{Object.defineProperty(RegExp.prototype,'test',saved);}
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(actual,expected);
});

test('bad signature alphabet is denied without RegExp.test',()=>{
 const x=fixture();x.envelope.signatureBase64Url='!'+x.envelope.signatureBase64Url.slice(1);
 const saved=Object.getOwnPropertyDescriptor(RegExp.prototype,'test');
 let out;
 try{
  Object.defineProperty(RegExp.prototype,'test',{configurable:true,writable:true,
   value(){throw Error('hostile regular expression method');}});
  out=inspect(x);
 }finally{Object.defineProperty(RegExp.prototype,'test',saved);}
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_ROSTER_SIGNATURE_ENCODING');
 assert.equal(out.authorization,'DENY');
});

test('invalid revocation fingerprint is denied with unchanged canonical hash rule',()=>{
 const x=fixture();
 x.envelope.claim.revokedSignerFingerprints[0]='G'.repeat(64);
 assert.equal(hash(x.envelope.claim),null);
 deny(x,'INVALID_KEY_ROSTER');
});

test('valid signed roster and standalone digest ignore poisoned String.includes',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const saved=Object.getOwnPropertyDescriptor(String.prototype,'includes');
 let out,actual;
 try{
  Object.defineProperty(String.prototype,'includes',{configurable:true,writable:true,
   value(){throw Error('hostile string includes');}});
  out=inspect(x);
  actual=hash(x.envelope.claim);
 }finally{Object.defineProperty(String.prototype,'includes',saved);}
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(actual,expected);
});

test('bad Base64URL signature is rejected with poisoned String.includes',()=>{
 const x=fixture();x.envelope.signatureBase64Url='!'+x.envelope.signatureBase64Url.slice(1);
 const saved=Object.getOwnPropertyDescriptor(String.prototype,'includes');
 let out;
 try{
  Object.defineProperty(String.prototype,'includes',{configurable:true,writable:true,
   value(){throw Error('hostile string includes');}});
  out=inspect(x);
 }finally{Object.defineProperty(String.prototype,'includes',saved);}
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_ROSTER_SIGNATURE_ENCODING');
 assert.equal(out.authorization,'DENY');
});

test('invalid revocation fingerprint is rejected without String.includes',()=>{
 const x=fixture();x.envelope.claim.revokedSignerFingerprints[0]='G'.repeat(64);
 const saved=Object.getOwnPropertyDescriptor(String.prototype,'includes');
 let result,digest;
 try{
  Object.defineProperty(String.prototype,'includes',{configurable:true,writable:true,
   value(){throw Error('hostile string includes');}});
  result=inspect(x);
  digest=hash(x.envelope.claim);
 }finally{Object.defineProperty(String.prototype,'includes',saved);}
 assert.equal(result.rosterValid,false);
 assert.equal(result.reason,'INVALID_KEY_ROSTER');
 assert.equal(result.authorization,'DENY');
 assert.equal(digest,null);
});

test('valid signed roster and digest ignore poisoned String.charCodeAt',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const saved=Object.getOwnPropertyDescriptor(String.prototype,'charCodeAt');
 let out,actual;
 try{
  Object.defineProperty(String.prototype,'charCodeAt',{configurable:true,writable:true,
   value(){throw Error('hostile charCodeAt');}});
  out=inspect(x);
  actual=hash(x.envelope.claim);
 }finally{Object.defineProperty(String.prototype,'charCodeAt',saved);}
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(actual,expected);
});

test('bad Base64URL signature is rejected with poisoned charCodeAt',()=>{
 const x=fixture();x.envelope.signatureBase64Url='!'+x.envelope.signatureBase64Url.slice(1);
 const saved=Object.getOwnPropertyDescriptor(String.prototype,'charCodeAt');
 let out;
 try{
  Object.defineProperty(String.prototype,'charCodeAt',{configurable:true,writable:true,
   value(){throw Error('hostile charCodeAt');}});
  out=inspect(x);
 }finally{Object.defineProperty(String.prototype,'charCodeAt',saved);}
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_ROSTER_SIGNATURE_ENCODING');
 assert.equal(out.authorization,'DENY');
});

test('non-ASCII revocation fingerprint is rejected without charCodeAt',()=>{
 const x=fixture();x.envelope.claim.revokedSignerFingerprints[0]='é'.repeat(64);
 const saved=Object.getOwnPropertyDescriptor(String.prototype,'charCodeAt');
 let out,digest;
 try{
  Object.defineProperty(String.prototype,'charCodeAt',{configurable:true,writable:true,
   value(){throw Error('hostile charCodeAt');}});
  out=inspect(x);
  digest=hash(x.envelope.claim);
 }finally{Object.defineProperty(String.prototype,'charCodeAt',saved);}
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
 assert.equal(digest,null);
});

test('valid signed roster and standalone digest ignore replaced global String',()=>{
 const x=fixture(),expected=hash(x.envelope.claim),original=globalThis.String;
 let out,actual,calls=0;
 try{
  globalThis.String=function(){calls++;throw Error('hostile global String');};
  out=inspect(x);
  actual=hash(x.envelope.claim);
 }finally{globalThis.String=original;}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(actual,expected);
});

test('roster rejects untrusted revocation with replaced global String',()=>{
 const x=fixture(),original=globalThis.String;
 x.envelope.claim.revokedSignerFingerprints[0]='G'.repeat(64);
 let out,digest,calls=0;
 try{
  globalThis.String=function(){calls++;throw Error('hostile global String');};
  out=inspect(x);
  digest=hash(x.envelope.claim);
 }finally{globalThis.String=original;}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
 assert.equal(digest,null);
});

test('valid signed roster and digest ignore poisoned Number.isSafeInteger',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const saved=Object.getOwnPropertyDescriptor(Number,'isSafeInteger');
 let out,actual;
 try{
  Object.defineProperty(Number,'isSafeInteger',{configurable:true,writable:true,
   value(){throw Error('hostile integer checker');}});
  out=inspect(x);
  actual=hash(x.envelope.claim);
 }finally{Object.defineProperty(Number,'isSafeInteger',saved);}
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(actual,expected);
});

test('fractional generation remains rejected if Number.isSafeInteger is forged',()=>{
 const x=fixture();x.envelope.claim.generation=9.5;
 const saved=Object.getOwnPropertyDescriptor(Number,'isSafeInteger');
 let out,digest;
 try{
  Object.defineProperty(Number,'isSafeInteger',{configurable:true,writable:true,
   value(){return true;}});
  out=inspect(x);
  digest=hash(x.envelope.claim);
 }finally{Object.defineProperty(Number,'isSafeInteger',saved);}
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
 assert.equal(digest,null);
});

test('unsafe generation cannot be accepted by forged integer predicate',()=>{
 const x=fixture();x.envelope.claim.generation=9007199254740992;
 const saved=Object.getOwnPropertyDescriptor(Number,'isSafeInteger');
 let out;
 try{
  Object.defineProperty(Number,'isSafeInteger',{configurable:true,writable:true,
   value(){return true;}});
  out=inspect(x);
 }finally{Object.defineProperty(Number,'isSafeInteger',saved);}
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
});

test('valid signed roster and digest ignore replaced Object.hasOwn',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const saved=Object.getOwnPropertyDescriptor(Object,'hasOwn');
 let calls=0,out,actual;
 try{
  Object.defineProperty(Object,'hasOwn',{configurable:true,writable:true,
   value(){calls++;throw Error('hostile Object.hasOwn');}});
  out=inspect(x);
  actual=hash(x.envelope.claim);
 }finally{Object.defineProperty(Object,'hasOwn',saved);}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(actual,expected);
});

test('accessor-injected roster cannot bypass pinned own-property predicate',()=>{
 const x=fixture(),saved=Object.getOwnPropertyDescriptor(Object,'hasOwn');
 let getterCalls=0,out;
 Object.defineProperty(x.envelope.claim,'generation',{
  configurable:true,enumerable:true,get(){getterCalls++;return 9;}
 });
 try{
  Object.defineProperty(Object,'hasOwn',{configurable:true,writable:true,
   value(){return true;}});
  out=inspect(x);
 }finally{Object.defineProperty(Object,'hasOwn',saved);}
 assert.equal(getterCalls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
});

test('revocation array getter is rejected with a forged Object.hasOwn',()=>{
 const x=fixture(),saved=Object.getOwnPropertyDescriptor(Object,'hasOwn');
 let getterCalls=0,out;
 Object.defineProperty(x.envelope.claim.revokedSignerFingerprints,'0',{
  configurable:true,enumerable:true,get(){getterCalls++;return '1'.repeat(64);}
 });
 try{
  Object.defineProperty(Object,'hasOwn',{configurable:true,writable:true,
   value(){return true;}});
  out=inspect(x);
 }finally{Object.defineProperty(Object,'hasOwn',saved);}
 assert.equal(getterCalls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
});

test('valid signed roster and digest ignore replaced reflection primitives',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const saved=[
  [Object,'getOwnPropertyDescriptor',Object.getOwnPropertyDescriptor],
  [Object,'getPrototypeOf',Object.getPrototypeOf],
  [Object,'defineProperty',Object.defineProperty],
  [Reflect,'ownKeys',Reflect.ownKeys]
 ];
 let out,actual;
 try{
  for(const [owner,key] of saved)owner[key]=()=>{
   throw Error('hostile reflection '+key);
  };
  out=inspect(x);
  actual=hash(x.envelope.claim);
 }finally{
  for(const [owner,key,fn] of saved)owner[key]=fn;
 }
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(actual,expected);
});

test('descriptor replacement cannot hide accessor in signed claim',()=>{
 const x=fixture();let calls=0;
 Object.defineProperty(x.envelope.claim,'generation',{
  configurable:true,enumerable:true,get(){calls++;return 1;}
 });
 const saved=Object.getOwnPropertyDescriptor;
 let out;
 try{
  Object.getOwnPropertyDescriptor=()=>({value:1,writable:true,enumerable:true,configurable:true});
  out=inspect(x);
 }finally{Object.getOwnPropertyDescriptor=saved;}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
});

test('forged ownKeys cannot conceal unexpected roster claim property',()=>{
 const x=fixture();
 x.envelope.claim.unauthorizedElevation=true;
 const saved=Reflect.ownKeys;
 let out;
 try{
  Reflect.ownKeys=value=>saved(value).filter(key=>key!=='unauthorizedElevation');
  out=inspect(x);
 }finally{Reflect.ownKeys=saved;}
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
});

test('valid roster evidence stays deeply frozen with replaced Object.freeze',()=>{
 const x=fixture(),saved=Object.getOwnPropertyDescriptor(Object,'freeze');
 let calls=0,out;
 try{
  Object.defineProperty(Object,'freeze',{configurable:true,writable:true,
   value(value){calls++;return value;}});
  out=inspect(x);
 }finally{Object.defineProperty(Object,'freeze',saved);}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(Object.isFrozen(out),true);
 assert.equal(Object.isFrozen(out.revokedSignerFingerprints),true);
 assert.equal(Object.isFrozen(out.unresolvedGates),true);
 assert.throws(()=>{out.authorization='ALLOW';},TypeError);
 assert.throws(()=>{out.revokedSignerFingerprints[0]='0'.repeat(64);},TypeError);
});

test('malformed roster DENY verdict stays frozen when Object.freeze is forged',()=>{
 const x=fixture(),saved=Object.getOwnPropertyDescriptor(Object,'freeze');
 x.envelope.claim.generation=0;
 let calls=0,out;
 try{
  Object.defineProperty(Object,'freeze',{configurable:true,writable:true,
   value(value){calls++;return value;}});
  out=inspect(x);
 }finally{Object.defineProperty(Object,'freeze',saved);}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
 assert.equal(Object.isFrozen(out),true);
 assert.throws(()=>{out.executionAllowed=true;},TypeError);
});

test('valid signed roster and standalone digest ignore replaced Array.isArray',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const saved=Object.getOwnPropertyDescriptor(Array,'isArray');
 let calls=0,out,actual;
 try{
  Object.defineProperty(Array,'isArray',{configurable:true,writable:true,
   value(){calls++;throw Error('hostile array brand predicate');}});
  out=inspect(x);
  actual=hash(x.envelope.claim);
 }finally{Object.defineProperty(Array,'isArray',saved);}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(actual,expected);
});

test('forged Array.isArray cannot reclassify plain revoked history as an array',()=>{
 const x=fixture(),saved=Object.getOwnPropertyDescriptor(Array,'isArray');
 x.envelope.claim.revokedSignerFingerprints={'0':'1'.repeat(64),length:1};
 let out,digest;
 try{
  Object.defineProperty(Array,'isArray',{configurable:true,writable:true,
   value(){return true;}});
  out=inspect(x);
  digest=hash(x.envelope.claim);
 }finally{Object.defineProperty(Array,'isArray',saved);}
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
 assert.equal(digest,null);
});

test('forged Array.isArray cannot reclassify a top-level array as a claim',()=>{
 const x=fixture(),saved=Object.getOwnPropertyDescriptor(Array,'isArray');
 const fields=['schema','registryKey','generation','previousRosterSha256',
  'activeSignerId','activeSignerFingerprint','revokedSignerFingerprints'];
 const claim=[];
 for(const field of fields)claim[field]=x.envelope.claim[field];
 x.envelope.claim=claim;
 let out,digest;
 try{
  Object.defineProperty(Array,'isArray',{configurable:true,writable:true,
   value(){return false;}});
  out=inspect(x);
  digest=hash(claim);
 }finally{Object.defineProperty(Array,'isArray',saved);}
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
 assert.equal(digest,null);
});

test('valid signed roster survives global Object and Array constructor replacement',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const originalObject=globalThis.Object,originalArray=globalThis.Array;
 let out,digest;
 try{
  globalThis.Object=function FakeObject(){};
  globalThis.Array=function FakeArray(){};
  out=inspect(x);
  digest=hash(x.envelope.claim);
 }finally{
  globalThis.Object=originalObject;
  globalThis.Array=originalArray;
 }
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(digest,expected);
 assert.equal(Object.isFrozen(out),true);
});

test('constructor replacement cannot disguise unrelated prototype in claim',()=>{
 const x=fixture(),originalObject=globalThis.Object;
 x.envelope.claim=Object.assign(Object.create(null),x.envelope.claim);
 let out,digest;
 try{
  globalThis.Object=function FakeObject(){};
  out=inspect(x);
  digest=hash(x.envelope.claim);
 }finally{globalThis.Object=originalObject;}
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
 assert.equal(digest,null);
});

test('constructor replacement does not let array subclass masquerade as plain history',()=>{
 const x=fixture(),originalArray=globalThis.Array;
 class RevocationSubclass extends Array {}
 x.envelope.claim.revokedSignerFingerprints=new RevocationSubclass('1'.repeat(64));
 let out,digest;
 try{
  globalThis.Array=function FakeArray(){};
  out=inspect(x);
  digest=hash(x.envelope.claim);
 }finally{globalThis.Array=originalArray;}
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
 assert.equal(digest,null);
});

test('valid signed roster and digest ignore replaced global BigInt',()=>{
 const x=fixture(),expected=hash(x.envelope.claim),original=globalThis.BigInt;
 let calls=0,out,actual;
 try{
  globalThis.BigInt=function(){calls++;throw Error('hostile BigInt');};
  out=inspect(x);
  actual=hash(x.envelope.claim);
 }finally{globalThis.BigInt=original;}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(actual,expected);
});

test('wrong governor public key remains denied with forged global BigInt',()=>{
 const x=fixture(),original=globalThis.BigInt;
 x.envelope.governorPublicJwk=jwk(attacker);
 let calls=0,out;
 try{
  globalThis.BigInt=function(){calls++;return 1n;};
  out=inspect(x);
 }finally{globalThis.BigInt=original;}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'GOVERNOR_KEY_SUBSTITUTION');
 assert.equal(out.authorization,'DENY');
});

test('invalid DER signature transport remains denied with replaced BigInt',()=>{
 const x=fixture(),original=globalThis.BigInt;
 x.envelope.signatureBase64Url=Buffer.from([0x30,0x06,0x02,0x01,0x00,0x02,0x01,0x01]).toString('base64url');
 let calls=0,out;
 try{
  globalThis.BigInt=function(){calls++;throw Error('hostile BigInt');};
  out=inspect(x);
 }finally{globalThis.BigInt=original;}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_ROSTER_SIGNATURE_ENCODING');
 assert.equal(out.authorization,'DENY');
});

test('valid signed roster and digest ignore replaced Buffer factories',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const savedFrom=Buffer.from,savedConcat=Buffer.concat;
 let out,digest;
 try{
  Buffer.from=()=>{throw Error('hostile Buffer.from');};
  Buffer.concat=()=>{throw Error('hostile Buffer.concat');};
  out=inspect(x);
  digest=hash(x.envelope.claim);
 }finally{
  Buffer.from=savedFrom;
  Buffer.concat=savedConcat;
 }
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(digest,expected);
});

test('wrong governor key remains denied with forged Buffer.from',()=>{
 const x=fixture(),saved=Buffer.from;
 x.envelope.governorPublicJwk=jwk(attacker);
 let out;
 try{
  Buffer.from=()=>{throw Error('hostile Buffer.from');};
  out=inspect(x);
 }finally{Buffer.from=saved;}
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'GOVERNOR_KEY_SUBSTITUTION');
 assert.equal(out.authorization,'DENY');
});

test('noncanonical signature remains denied with replaced Buffer factories',()=>{
 const x=fixture(),savedFrom=Buffer.from,savedConcat=Buffer.concat;
 x.envelope.signatureBase64Url=Buffer.from([0x30,0x06,0x02,0x01,0x00,0x02,0x01,0x01]).toString('base64url');
 let out;
 try{
  Buffer.from=()=>{throw Error('hostile Buffer.from');};
  Buffer.concat=()=>{throw Error('hostile Buffer.concat');};
  out=inspect(x);
 }finally{
  Buffer.from=savedFrom;
  Buffer.concat=savedConcat;
 }
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_ROSTER_SIGNATURE_ENCODING');
 assert.equal(out.authorization,'DENY');
});

test('valid roster survives hostile Buffer.prototype.toString after module load',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const saved=Object.getOwnPropertyDescriptor(Buffer.prototype,'toString');
 let calls=0,out,actual;
 try{
  Object.defineProperty(Buffer.prototype,'toString',{configurable:true,writable:true,
   value(){calls++;throw Error('hostile binary encoding');}});
  out=inspect(x);
  actual=hash(x.envelope.claim);
 }finally{Object.defineProperty(Buffer.prototype,'toString',saved);}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(actual,expected);
});

test('hostile Buffer.prototype.toString cannot conceal governor key replacement',()=>{
 const x=fixture();x.envelope.governorPublicJwk=jwk(attacker);
 const saved=Object.getOwnPropertyDescriptor(Buffer.prototype,'toString');
 let calls=0,out;
 try{
  Object.defineProperty(Buffer.prototype,'toString',{configurable:true,writable:true,
   value(){calls++;return '0'.repeat(64);}});
  out=inspect(x);
 }finally{Object.defineProperty(Buffer.prototype,'toString',saved);}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'GOVERNOR_KEY_SUBSTITUTION');
 assert.equal(out.authorization,'DENY');
});

test('hostile Buffer.prototype.toString cannot canonicalize invalid DER',()=>{
 const x=fixture();
 x.envelope.signatureBase64Url=Buffer.from([0x30,0x06,0x02,0x01,0x00,0x02,0x01,0x01]).toString('base64url');
 const saved=Object.getOwnPropertyDescriptor(Buffer.prototype,'toString');
 let calls=0,out;
 try{
  Object.defineProperty(Buffer.prototype,'toString',{configurable:true,writable:true,
   value(){calls++;throw Error('hostile binary encoding');}});
  out=inspect(x);
 }finally{Object.defineProperty(Buffer.prototype,'toString',saved);}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_ROSTER_SIGNATURE_ENCODING');
 assert.equal(out.authorization,'DENY');
});

test('valid roster and digest ignore replaced Hash.prototype methods',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const prototype=Object.getPrototypeOf(createHash('sha256'));
 const update=Object.getOwnPropertyDescriptor(prototype,'update');
 const digest=Object.getOwnPropertyDescriptor(prototype,'digest');
 let out,actual,called=0;
 try{
  Object.defineProperty(prototype,'update',{configurable:true,writable:true,
   value(){called++;throw Error('hostile SHA-256 update');}});
  Object.defineProperty(prototype,'digest',{configurable:true,writable:true,
   value(){called++;throw Error('hostile SHA-256 digest');}});
  out=inspect(x);
  actual=hash(x.envelope.claim);
 }finally{
  Object.defineProperty(prototype,'update',update);
  Object.defineProperty(prototype,'digest',digest);
 }
 assert.equal(called,0);
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.authorization,'DENY');
 assert.equal(actual,expected);
});

test('forged SHA-256 digest cannot approve substitute governor key',()=>{
 const x=fixture();x.envelope.governorPublicJwk=jwk(attacker);
 const prototype=Object.getPrototypeOf(createHash('sha256'));
 const original=Object.getOwnPropertyDescriptor(prototype,'digest');
 let out,called=0;
 try{
  Object.defineProperty(prototype,'digest',{configurable:true,writable:true,
   value(){called++;return x.expectedGovernorFingerprint;}});
  out=inspect(x);
 }finally{Object.defineProperty(prototype,'digest',original);}
 assert.equal(called,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'GOVERNOR_KEY_SUBSTITUTION');
 assert.equal(out.authorization,'DENY');
});

test('standalone roster hash is independent of hostile SHA-256 update',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const prototype=Object.getPrototypeOf(createHash('sha256'));
 const original=Object.getOwnPropertyDescriptor(prototype,'update');
 let digest,called=0;
 try{
  Object.defineProperty(prototype,'update',{configurable:true,writable:true,
   value(){called++;return this;}});
  digest=hash(x.envelope.claim);
 }finally{Object.defineProperty(prototype,'update',original);}
 assert.equal(called,0);
 assert.equal(digest,expected);
});

test('revoked-array Proxy fails closed before descriptor traps execute',()=>{
 const x=fixture();let calls=0;
 x.envelope.claim.revokedSignerFingerprints=new Proxy(
  x.envelope.claim.revokedSignerFingerprints,{
   getOwnPropertyDescriptor(){calls++;throw Error('hostile descriptor trap');}
  });
 const out=inspect(x),digest=hash(x.envelope.claim);
 assert.equal(calls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
 assert.equal(digest,null);
});

test('top-level Proxy fails closed before enumeration traps execute',()=>{
 const x=fixture();let calls=0;
 const input=new Proxy(x,{
  ownKeys(){calls++;throw Error('hostile enumeration trap');}
 });
 const out=inspect(input);
 assert.equal(calls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
});

test('Proxy descriptor accessor is quarantined without invoking getter or trap',()=>{
 const x=fixture();let getters=0,descriptors=0;
 x.envelope.claim=new Proxy(x.envelope.claim,{
  getOwnPropertyDescriptor(target,key){
   descriptors++;
   if(key==='generation')return {configurable:true,enumerable:true,
    get(){getters++;return 9;}};
   return Reflect.getOwnPropertyDescriptor(target,key);
  }
 });
 const out=inspect(x),digest=hash(x.envelope.claim);
 assert.equal(descriptors,0);
 assert.equal(getters,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
 assert.equal(digest,null);
});

test('successful roster evidence has canonical digest for the exact signed snapshot',()=>{
 const x=fixture(),out=inspect(x);
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.match(out.rosterSha256,/^[0-9a-f]{64}$/);
 assert.equal(out.rosterSha256,hash(x.envelope.claim));
 const canonical=JSON.stringify(x.envelope.claim);
 const independent=createHash('sha256')
  .update(Buffer.from('PALACO-CITADEL-DETACHED-READER-KEY-ROSTER-V1\n'))
  .update(canonical).digest('hex');
 assert.equal(out.rosterSha256,independent);
 assert.equal(out.authorization,'DENY');
 assert.equal(out.trust,'NOT_ESTABLISHED');
});

test('invalid signed roster never emits a positive evidence digest',()=>{
 const x=fixture();
 x.envelope.claim.activeSignerFingerprint='f'.repeat(64);
 const out=inspect(x);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_ROSTER_SIGNATURE');
 assert.equal(Object.hasOwn(out,'rosterSha256'),false);
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
});

test('governor JWK Proxy is denied without executing hostile key traps',()=>{
 const x=fixture();let calls=0;
 x.envelope.governorPublicJwk=new Proxy(x.envelope.governorPublicJwk,{
  ownKeys(){calls++;throw Error('hostile JWK enumeration');},
  getPrototypeOf(){calls++;throw Error('hostile JWK prototype');}
 });
 const out=inspect(x);
 assert.equal(calls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'GOVERNOR_KEY_SUBSTITUTION');
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
});

test('prior revocation Proxy is denied before property traps execute',()=>{
 const x=fixture();let calls=0;
 x.priorRevokedSignerFingerprints=new Proxy(x.priorRevokedSignerFingerprints,{
  getOwnPropertyDescriptor(){calls++;throw Error('hostile prior descriptor');},
  getPrototypeOf(){calls++;throw Error('hostile prior prototype');}
 });
 const out=inspect(x);
 assert.equal(calls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_KEY_ROSTER');
 assert.equal(out.authorization,'DENY');
 assert.equal(out.releaseAllowed,false);
});

test('valid signed roster and digest ignore replaced Reflect.apply',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const saved=Reflect.apply;
 let calls=0,out,digest;
 try{
  Reflect.apply=()=>{calls++;throw Error('hostile Reflect.apply');};
  out=inspect(x);
  digest=hash(x.envelope.claim);
 }finally{Reflect.apply=saved;}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.rosterSha256,expected);
 assert.equal(digest,expected);
 assert.equal(out.authorization,'DENY');
});

test('hostile Reflect.apply cannot approve substituted governor key',()=>{
 const x=fixture();x.envelope.governorPublicJwk=jwk(attacker);
 const saved=Reflect.apply;
 let calls=0,out;
 try{
  Reflect.apply=()=>{calls++;return x.expectedGovernorFingerprint;};
  out=inspect(x);
 }finally{Reflect.apply=saved;}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'GOVERNOR_KEY_SUBSTITUTION');
 assert.equal(out.authorization,'DENY');
});

test('invalid signature remains denied under changed Reflect.apply',()=>{
 const x=fixture(),saved=Reflect.apply;
 x.envelope.signatureBase64Url=Buffer.from(
  [0x30,0x06,0x02,0x01,0x00,0x02,0x01,0x01]).toString('base64url');
 let calls=0,out;
 try{
  Reflect.apply=()=>{calls++;throw Error('hostile Reflect.apply');};
  out=inspect(x);
 }finally{Reflect.apply=saved;}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'INVALID_ROSTER_SIGNATURE_ENCODING');
 assert.equal(out.authorization,'DENY');
});

test('valid signed roster survives forged PublicKeyObject export method',()=>{
 const x=fixture(),expected=hash(x.envelope.claim);
 const prototype=Object.getPrototypeOf(governor.publicKey);
 const original=Object.getOwnPropertyDescriptor(prototype,'export');
 let calls=0,out;
 try{
  Object.defineProperty(prototype,'export',{configurable:true,writable:true,
   value(){calls++;throw Error('hostile key export');}});
  out=inspect(x);
 }finally{Object.defineProperty(prototype,'export',original);}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,true,JSON.stringify(out));
 assert.equal(out.rosterSha256,expected);
 assert.equal(out.authorization,'DENY');
});

test('forged PublicKeyObject export cannot spoof pinned governor fingerprint',()=>{
 const x=fixture();
 const legitDer=governor.publicKey.export({format:'der',type:'spki'});
 x.envelope.governorPublicJwk=jwk(attacker);
 const prototype=Object.getPrototypeOf(governor.publicKey);
 const original=Object.getOwnPropertyDescriptor(prototype,'export');
 let calls=0,out;
 try{
  Object.defineProperty(prototype,'export',{configurable:true,writable:true,
   value(){calls++;return legitDer;}});
  out=inspect(x);
 }finally{Object.defineProperty(prototype,'export',original);}
 assert.equal(calls,0);
 assert.equal(out.rosterValid,false);
 assert.equal(out.reason,'GOVERNOR_KEY_SUBSTITUTION');
 assert.equal(out.authorization,'DENY');
 assert.equal(out.executionAllowed,false);
});
