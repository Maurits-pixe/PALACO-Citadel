'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),crypto=require('node:crypto');
const {verifyPair}=require('./github-constitutional-pair-v7200.cjs');
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected fields');}
function key(id){const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');return {privateKey,member:{id,public_key_pem:publicKey.export({format:'pem',type:'spki'}),spki_sha256:crypto.createHash('sha256').update(publicKey.export({format:'der',type:'spki'})).digest('hex')}};}
function fixture(){
 const keys=[key('signer-a'),key('signer-b')],payload={position:1,authorization:'DENY'},role='root-consent';
 const messageFor=(r,p)=>Buffer.from('TEST-DOMAIN\0'+r+'\0'+JSON.stringify(p));
 const signatures=keys.map(k=>({id:k.member.id,spki_sha256:k.member.spki_sha256,signature:crypto.sign(null,messageFor(role,payload),k.privateKey).toString('base64url')}));
 return {members:keys.map(k=>k.member),role,payload,signatures,messageFor,exact,rejection:'signature rejected'};
}
test('v7.200 accepts exact two Ed25519 signatures',()=>{verifyPair(fixture());});
test('v7.200 rejects incomplete and excessive signature sets',()=>{const f=fixture();for(const signatures of [[],[f.signatures[0]],[...f.signatures,f.signatures[0]]])assert.throws(()=>verifyPair({...f,signatures}),/Two signatures/);});
test('v7.200 rejects swapped, duplicate and mismatched identities',()=>{const f=fixture();for(const signatures of [[...f.signatures].reverse(),[f.signatures[0],f.signatures[0]]])assert.throws(()=>verifyPair({...f,signatures}),/Wrong or revoked/);});
test('v7.200 rejects mismatched SPKI and extra signature fields',()=>{const f=fixture(),[a,b]=f.signatures;assert.throws(()=>verifyPair({...f,signatures:[{...a,spki_sha256:'0'.repeat(64)},b]}),/Signer key mismatch/);assert.throws(()=>verifyPair({...f,signatures:[{...a,extra:true},b]}),/Unexpected fields/);});
test('v7.200 rejects padding and noncanonical base64url',()=>{const f=fixture(),[a,b]=f.signatures;assert.throws(()=>verifyPair({...f,signatures:[{...a,signature:a.signature+'='},b]}),/Invalid signature/);const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_',i=alphabet.indexOf(a.signature.at(-1));assert.equal(i%16,0);assert.throws(()=>verifyPair({...f,signatures:[{...a,signature:a.signature.slice(0,-1)+alphabet[i+1]},b]}));});
test('v7.200 role and payload separation unchanged',()=>{const f=fixture();assert.throws(()=>verifyPair({...f,role:'assessor-consent'}),/signature rejected/);assert.throws(()=>verifyPair({...f,payload:{...f.payload,authorization:'ALLOW'}}),/signature rejected/);});
test('v7.200 verifies both signatures each invocation without reusable acceptance',()=>{const f=fixture();let calls=0;const messageFor=(...a)=>{calls++;return f.messageFor(...a);};verifyPair({...f,messageFor});verifyPair({...f,messageFor});assert.equal(calls,4);const [a,b]=f.signatures;assert.throws(()=>verifyPair({...f,messageFor,signatures:[a,{...b,signature:Buffer.alloc(64).toString('base64url')}]}),/signature rejected/);assert.equal(calls,6);});
