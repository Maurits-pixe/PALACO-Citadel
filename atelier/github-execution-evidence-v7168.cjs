'use strict';
// Candidate-controlled diagnostics only; not independent execution attestation.
const assert=require('node:assert/strict'),crypto=require('node:crypto'),fs=require('node:fs'),path=require('node:path');
const PINS=Object.freeze({
 "github-context-worker-v7167.cjs": "73b42536375e788f1c7ad501ec85abdbcb150e02",
 "github-context-transport-v7167.cjs": "94fd53a88839add8fe4f201b50e1952ae10df494",
 "github-cross-process-mutation-v7167.cjs": "35c5ac8dc66fc74730656d93453574922aadf3e8",
 "github-immutable-context-v7165.cjs": "44b1abf87e74ea41149bd040ff2e4bfeb8757eb7",
 "github-exact-dependency-v7163.cjs": "a0391ffb485d76ba9bfb836eb9bdea9839c9e431",
 "github-mutation-replay-v7166.cjs": "63c2dded29d400fbd89dbe55ee2cb992e7e0f89d",
 "github-receipt-witness-history-checkpoint-publication-receipts.cjs": "36d0174cad20d7cea2baf1da3e7d6efadefd802a",
 "github-custodian-key-registry.cjs": "bebb25eed25ac7c7912b9cdadc0a48efadbc22b5"
});
const BASELINE='335fbfc6d10ec96bc9fe9b26fdcc27a62661ef2b',MAX_FILE=512*1024,MAX_ENTRIES=4;
const DOMAIN='PALACO-CITADEL-DIAGNOSTIC-EXECUTION-V7168\0';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const digest=(kind,x)=>sha(DOMAIN+kind+'\0'+JSON.stringify(x));
const GENESIS=digest('genesis',BASELINE);
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function measure(directory=__dirname){
 const rows=[];
 for(const name of Object.keys(PINS).sort()){
  const file=path.join(directory,name),pre=fs.lstatSync(file);
  assert.ok(pre.isFile()&&!pre.isSymbolicLink()&&pre.size>0&&pre.size<=MAX_FILE,'Invalid source file');
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
  let b;
  try{
   const first=fs.fstatSync(fd,{bigint:true});
   assert.ok(first.isFile()&&first.size>0n&&first.size<=BigInt(MAX_FILE),'Invalid source size');
   b=Buffer.alloc(Number(first.size));let off=0;
   while(off<b.length){const n=fs.readSync(fd,b,off,b.length-off,null);assert.ok(n>0,'Truncated source');off+=n;}
   const end=fs.fstatSync(fd,{bigint:true}),last=fs.lstatSync(file,{bigint:true});
   for(const k of ['dev','ino','size','mtimeNs','ctimeNs']){assert.equal(first[k],end[k],'Source changed during read');assert.equal(first[k],last[k],'Source path changed');}
  }finally{fs.closeSync(fd);}
  const git=crypto.createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex');
  assert.equal(git,PINS[name],'Historical source pin mismatch: '+name);
  rows.push({name,git_blob:git,sha256:sha(b),bytes:b.length});
 }
 return Object.freeze({baseline:BASELINE,count:rows.length,source_sha256:digest('sources',rows)});
}
function challengeFor({sequence,previous_sha256,nonce,frame_sha256,input_sha256,output_sha256,source_sha256}){
 assert.ok(Number.isSafeInteger(sequence)&&sequence>=1&&sequence<=MAX_ENTRIES,'Invalid sequence');
 for(const v of [previous_sha256,nonce,frame_sha256,input_sha256,output_sha256,source_sha256])assert.ok(hex(v),'Invalid challenge digest');
 return {schema:'palaco.citadel.execution-challenge/1',sequence,previous_sha256,nonce,frame_sha256,input_sha256,output_sha256,source_sha256,
  baseline:BASELINE,authorization:'DENY',release_approved:false};
}
function receiptFor(challenge,result){
 const expected=challengeFor(challenge);assert.deepEqual(challenge,expected,'Unexpected challenge');
 assert.equal(result.frame_sha256,challenge.frame_sha256);assert.equal(result.input_sha256,challenge.input_sha256);assert.equal(result.output_sha256,challenge.output_sha256);
 const {validateResponse}=require('./github-cross-process-mutation-v7167.cjs');
 validateResponse({status:0,stdout:JSON.stringify(result),stderr:''},{sha256:challenge.frame_sha256,input_sha256:challenge.input_sha256},challenge.output_sha256);
 const body={schema:'palaco.citadel.execution-receipt/1',challenge,result,authorization:'DENY',release_approved:false};
 return {...body,receipt_sha256:digest('receipt',body)};
}
function verifyReceipt(receipt,challenge){
 assert.deepEqual(receipt,receiptFor(challenge,receipt.result),'Execution receipt mismatch');return receipt.receipt_sha256;
}
function createLedger(){
 const entries=[],spent=new Set();let head=GENESIS;
 return Object.freeze({
  challenge(frame,output,source,nonce=crypto.randomBytes(32).toString('hex')){
   assert.ok(entries.length<MAX_ENTRIES&&!spent.has(nonce),'Execution budget or reused nonce');
   return challengeFor({sequence:entries.length+1,previous_sha256:head,nonce,frame_sha256:frame.sha256,input_sha256:frame.input_sha256,output_sha256:output,source_sha256:source});
  },
  append(receipt,expected){
   assert.ok(entries.length<MAX_ENTRIES&&!spent.has(expected.nonce),'Execution budget or reused nonce');
   assert.equal(expected.sequence,entries.length+1,'Execution sequence mismatch');assert.equal(expected.previous_sha256,head,'Execution predecessor mismatch');
   const next=verifyReceipt(receipt,expected);spent.add(expected.nonce);entries.push(next);head=next;return head;
  },
  report(){return {schema:'palaco.citadel.local-execution-continuity/1',count:entries.length,head_sha256:head,genesis_sha256:GENESIS,
   pinned_source_files:Object.keys(PINS).length,complete_dependency_graph_verified:false,independent_execution_authority_verified:false,
   durable_anti_rollback_verified:false,authorization:'DENY',release_approved:false};}
 });
}
module.exports={BASELINE,PINS,GENESIS,MAX_ENTRIES,measure,challengeFor,receiptFor,verifyReceipt,createLedger};
