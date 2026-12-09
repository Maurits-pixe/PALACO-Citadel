'use strict';
// Test-process-only transcript and optional experimental primitive. No production imports.
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {installFixture,TARGET}=require('./github-deterministic-fixture-v7160.cjs');
const {createExperiment,MAX_MESSAGE_BYTES}=require('./github-ed25519-primitive-experiment-v7156.cjs');
const MAX_TRANSCRIPT_BYTES=512*1024*1024,MAX_CALLS=1000000;
const ordinary=b=>Buffer.isBuffer(b)&&Object.getPrototypeOf(b.buffer)===ArrayBuffer.prototype;
function createTranscript({maxCalls=MAX_CALLS,maxBytes=MAX_TRANSCRIPT_BYTES}={}){
 assert.ok(Number.isSafeInteger(maxCalls)&&maxCalls>=1&&maxCalls<=MAX_CALLS&&Number.isSafeInteger(maxBytes)&&maxBytes>=1&&maxBytes<=MAX_TRANSCRIPT_BYTES,'Invalid transcript budget');
 const hash=crypto.createHash('sha256').update('PALACO TEST PRIMITIVE TRANSCRIPT v7.160\0');
 let calls=0,bytes=0,unsupported=0,overflow=false;
 function add(der,message,signature,result){
  if(overflow)return {calls,reason:'ALREADY_SATURATED',cost:0};
  const cost=der.length+message.length+signature.length+13;
  if(calls>=maxCalls||bytes+cost>maxBytes){overflow=true;return {calls,reason:calls>=maxCalls?'CALL_CAP':'BYTE_CAP',cost};}
  for(const part of [der,message,signature]){
   const len=Buffer.alloc(4);len.writeUInt32BE(part.length);hash.update(len);hash.update(part);
  }
  hash.update(Buffer.from([result?1:0]));calls++;bytes+=cost;return {calls,reason:null,cost};
 }
 return {add,unsupported:()=>{unsupported++;},report:()=>({calls,bytes,unsupported,overflow,sha256:hash.copy().digest('hex')})};
}
function install(mode){
 assert.ok(mode==='native'||mode==='experimental','Invalid fixture diagnostic mode');
 assert.equal(require('node:path').resolve(process.argv[1]),TARGET,'Test target only');
 installFixture();
 const {createEmitter}=require('./github-transcript-saturation-v7164.cjs');
 const original=crypto.verify,scope=mode==='experimental'?createExperiment({native:original}):null,t=createTranscript();
 const emitter=createEmitter({transcript:t,emit:line=>process.stderr.write(line+'\n')});
 crypto.verify=function(...args){
  const [alg,message,publicKey,signature]=args;
  if(args.length!==4||alg!==null||!ordinary(message)||message.length>MAX_MESSAGE_BYTES||
   !ordinary(signature)||signature.length!==64||!(publicKey instanceof crypto.KeyObject)||
   publicKey.type!=='public'||publicKey.asymmetricKeyType!=='ed25519'){
   t.unsupported();return Reflect.apply(original,this,args);
  }
  const msg=Buffer.from(message),sig=Buffer.from(signature),der=publicKey.export({format:'der',type:'spki'});
  const result=scope?scope.verify({publicKey,message:msg,signature:sig}):Reflect.apply(original,this,[null,msg,publicKey,sig]);
  emitter.add(der,msg,sig,result);
  return result;
 };
 process.on('exit',()=>{
  const stats=scope?scope.stats():null;if(scope)scope.close();
  process.stderr.write('[fixture-final-v7160] '+JSON.stringify({...t.report(),stats,authorization:'DENY',release_approved:false})+'\n');
 });
}
if(process.execArgv.some(x=>x.endsWith('github-saturated-transcript-v7164.cjs'))&&require.main!==module)install(process.env.PALACO_FIXTURE_MODE);
module.exports={createTranscript,install,MAX_TRANSCRIPT_BYTES,MAX_CALLS};
