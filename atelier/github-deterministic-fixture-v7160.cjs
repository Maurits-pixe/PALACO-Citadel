'use strict';
// DETERMINISTIC PUBLIC TEST KEYS ONLY. Never use for production or trust roots.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const path=require('node:path');
const fs=require('node:fs');
const Module=require('node:module');
const TARGET=path.join(__dirname,'github-checkpoint-attestation-witness-continuity.test.cjs');
const BLOB='8e13ece63c007822d0a93f61428fda0e8f9fa42b',SITES=39;
const PREFIX=Buffer.from('302e020100300506032b657004220420','hex');
function createTestKeys(){
 let index=0;
 return function(){
  assert.ok(index<100000,'Deterministic fixture key budget exceeded');
  const seed=crypto.createHash('sha256').update('PALACO PUBLIC TEST FIXTURE v7.160\0'+String(++index)).digest();
  const privateKey=crypto.createPrivateKey({key:Buffer.concat([PREFIX,seed]),format:'der',type:'pkcs8'});
  return {privateKey,publicKey:crypto.createPublicKey(privateKey)};
 };
}
function transform(source){
 const bytes=Buffer.from(source,'utf8');
 const blob=crypto.createHash('sha1').update('blob '+bytes.length+'\0').update(bytes).digest('hex');
 assert.equal(blob,BLOB,'Historical fixture blob changed');
 const re=/crypto\.generateKeyPairSync\('ed25519'\)/g;
 assert.equal([...source.matchAll(re)].length,SITES,'Unexpected fixture key generation sites');
 return source.replace("'use strict';","'use strict';\nconst __palacoPublicTestKeys160=require('./github-deterministic-fixture-v7160.cjs').createTestKeys();").replace(re,'__palacoPublicTestKeys160()');
}
function installFixture(){
 const previous=Module._extensions['.cjs']||Module._extensions['.js'];
 Module._extensions['.cjs']=function(module,filename){
  if(filename!==TARGET)return previous(module,filename);
  return module._compile(transform(fs.readFileSync(filename,'utf8')),filename);
 };
}
module.exports={TARGET,BLOB,SITES,createTestKeys,transform,installFixture};
