#!/usr/bin/env node
// Disposable detached attestor: no DB access, private key exists only in signer process.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash,createPublicKey,generateKeyPairSync,sign,verify} from 'node:crypto';
const DOMAIN=Buffer.from('PALACO-CITADEL-DETACHED-READER-ATTESTATION-CI-V1\n');
const FIELDS=['registryKey','nonceSha256','readerId','epoch','anchorSha256',
 'evidenceSha256','receiptSha256','transactionSha256','storeVersion','commitState'];
const identifier=s=>typeof s==='string'&&/^[a-z0-9-]{3,80}$/.test(s);
const hex=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const own=o=>o&&typeof o==='object'&&!Array.isArray(o)&&
 Object.getPrototypeOf(o)===Object.prototype;
function validate(row){
 assert.ok(own(row),'invalid row');
 assert.deepEqual(Object.keys(row).sort(),FIELDS.slice().sort(),'unexpected fields');
 assert.ok(identifier(row.registryKey)&&identifier(row.readerId));
 for(const name of ['nonceSha256','anchorSha256','evidenceSha256','receiptSha256','transactionSha256'])
 assert.ok(hex(row[name]),name);
 assert.ok(Number.isSafeInteger(row.epoch)&&row.epoch>0);
 assert.ok(Number.isSafeInteger(row.storeVersion)&&row.storeVersion>0);
 assert.equal(row.commitState,'COMMITTED');
}
function payload(row){return Buffer.concat([DOMAIN,Buffer.from(JSON.stringify(row))]);}
const mode=process.argv[2];
if(mode==='sign'){
 assert.equal(process.env.PGPASSWORD,undefined,'DB secret forbidden in signer');
 assert.equal(process.env.PGUSER,undefined,'DB login forbidden in signer');
 const raw=await new Promise((resolve,reject)=>{
  let text='';process.stdin.setEncoding('utf8');
  process.stdin.on('data',part=>{text+=part;if(text.length>8192)reject(Error('oversized receipt'));});
  process.stdin.on('end',()=>resolve(text));
  process.stdin.on('error',reject);
 });
 const row=JSON.parse(raw);validate(row);
 const {privateKey,publicKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const j=publicKey.export({format:'jwk'});
 const fingerprint=createHash('sha256').update(publicKey.export({format:'der',type:'spki'})).digest('hex');
 const signatureBase64Url=sign('sha256',payload(row),privateKey).toString('base64url');
 process.stdout.write(JSON.stringify({row,publicJwk:{kty:'EC',crv:'P-256',x:j.x,y:j.y},
  fingerprint,signatureBase64Url})+'\n');
}else if(mode==='verify'){
 assert.equal(process.argv.length,5,'verify requires committed row and signed attestation files');
 const row=JSON.parse(readFileSync(process.argv[3],'utf8'));
 const evidence=JSON.parse(readFileSync(process.argv[4],'utf8'));
 validate(row);validate(evidence.row);
 assert.deepEqual(evidence.row,row,'claimed receipt differs from committed readback');
 assert.ok(own(evidence.publicJwk));
 assert.deepEqual(Object.keys(evidence.publicJwk).sort(),['kty','crv','x','y'].sort());
 assert.equal(evidence.publicJwk.kty,'EC');assert.equal(evidence.publicJwk.crv,'P-256');
 assert.ok(hex(evidence.fingerprint));
 const key=createPublicKey({key:evidence.publicJwk,format:'jwk'});
 assert.equal(key.asymmetricKeyType,'ec');
 assert.equal(key.asymmetricKeyDetails?.namedCurve,'prime256v1');
 assert.equal(createHash('sha256').update(key.export({format:'der',type:'spki'})).digest('hex'),
  evidence.fingerprint);
 assert.ok(typeof evidence.signatureBase64Url==='string'&&
  /^[A-Za-z0-9_-]{11,107}$/.test(evidence.signatureBase64Url));
 const raw=Buffer.from(evidence.signatureBase64Url,'base64url');
 assert.equal(raw.toString('base64url'),evidence.signatureBase64Url);
 assert.ok(verify('sha256',payload(row),key,raw),'invalid detached signature');
 console.log('PASS: detached attestation matches readback; evidence only, DENY');
}else{
 throw Error('usage: node registry-pin-detached-readback-attestor-ci.mjs sign|verify <row> <attestation>');
}
