'use strict';
// Common cryptographic primitive for v7.194–199. Caller still validates roster,
// role policy and exact signed payload. No cache, no authority, no threshold change.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
function verifyPair({members,role,payload,signatures,messageFor,exact,rejection}){
 assert.ok(Array.isArray(signatures)&&signatures.length===2&&members.length===2,'Two signatures required');
 for(let i=0;i<2;i++){
  const m=members[i],s=signatures[i];
  exact(s,['id','spki_sha256','signature']);
  assert.equal(s.id,m.id,'Wrong or revoked signer');
  assert.equal(s.spki_sha256,m.spki_sha256,'Signer key mismatch');
  assert.ok(typeof s.signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(s.signature),'Invalid signature');
  const b=Buffer.from(s.signature,'base64url');
  assert.equal(b.length,64);assert.equal(b.toString('base64url'),s.signature);
  assert.ok(crypto.verify(null,messageFor(role,payload),crypto.createPublicKey(m.public_key_pem),b),rejection);
 }
}
module.exports=Object.freeze({verifyPair});
