'use strict';
// v7.156 isolated experimental primitive, NOT wired into any authorization verifier.
// Cache only successful Ed25519 primitive results within one explicitly closed scope.
// Exact tuple keys, not object identity or untrusted proof summaries.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const MAX_MESSAGE_BYTES=256*1024,MAX_ENTRIES=128,MAX_CACHED_KEY_BYTES=2*1024*1024;
const ordinary=b=>Buffer.isBuffer(b)&&Object.getPrototypeOf(b.buffer)===ArrayBuffer.prototype;
function createExperiment({maxEntries=MAX_ENTRIES,maxKeyBytes=MAX_CACHED_KEY_BYTES,native=crypto.verify}={}){
 assert.equal(typeof native,'function','Native primitive required');
 assert.ok(Number.isSafeInteger(maxEntries)&&maxEntries>=0&&maxEntries<=MAX_ENTRIES,'Invalid experimental entry budget');
 assert.ok(Number.isSafeInteger(maxKeyBytes)&&maxKeyBytes>=0&&maxKeyBytes<=MAX_CACHED_KEY_BYTES,'Invalid experimental byte budget');
 let closed=false,used=0,calls=0,nativeCalls=0,hits=0;
 const successful=new Set();
 function verify({publicKey,message,signature}){
  assert.ok(!closed,'Experimental verification scope closed');
  assert.ok(publicKey instanceof crypto.KeyObject&&publicKey.type==='public'&&publicKey.asymmetricKeyType==='ed25519','Ed25519 public KeyObject required');
  assert.ok(ordinary(message)&&message.length<=MAX_MESSAGE_BYTES,'Bounded ordinary message Buffer required');
  assert.ok(ordinary(signature)&&signature.length===64,'Exact ordinary Ed25519 signature Buffer required');
  const data=Buffer.from(message),sig=Buffer.from(signature);
  const der=publicKey.export({format:'der',type:'spki'});
  // The alphabet contains no colons; the tuple encoding is injective.
  const key=der.toString('base64')+':'+data.toString('base64')+':'+sig.toString('base64');
  calls++;
  if(successful.has(key)){hits++;return true;}
  nativeCalls++;
  const result=native(null,data,publicKey,sig);
  // No negative result caching; every novel tuple reaches the original primitive.
  const cost=key.length*2;
  if(result&&successful.size<maxEntries&&used+cost<=maxKeyBytes){successful.add(key);used+=cost;}
  return result;
 }
 function stats(){return Object.freeze({calls,native_calls:nativeCalls,hits,entries:successful.size,
  estimated_tuple_bytes:used,closed,authorization:'DENY',release_approved:false});}
 function close(){successful.clear();used=0;closed=true;}
 return Object.freeze({verify,stats,close});
}
module.exports={MAX_MESSAGE_BYTES,MAX_ENTRIES,MAX_CACHED_KEY_BYTES,createExperiment};
