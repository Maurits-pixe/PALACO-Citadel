'use strict';
// v7.17 — immutable local receipt-evidence archive, NOT independently attested custody.
// All input signatures checked before staging; all archived bytes rechecked afterwards.
const fs=require('node:fs'),path=require('node:path');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {verifyReceipts}=require('./github-dual-sync-receipt.cjs');
const HASH=/^[a-f0-9]{64}$/;
const DIR=/^receipt-([a-f0-9]{64})$/;
const FILES=['proposal.json','receipt-a.json','receipt-b.json','manifest.json'];
const LIMIT='Local, cryptographically verified evidence inventory; remote custody, source independence, long-term retention and publication are NOT established';
function exact(o,fields){return o!==null&&typeof o==='object'&&!Array.isArray(o)&&
 JSON.stringify(Object.keys(o).sort())===JSON.stringify([...fields].sort());}
function safeRead(file,limit){
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{
  const st=fs.fstatSync(fd);
  if(!st.isFile()||st.size<1||st.size>limit)throw Error('Invalid receipt archive member');
  const bytes=Buffer.alloc(st.size);let off=0;
  while(off<bytes.length){const n=fs.readSync(fd,bytes,off,bytes.length-off,off);if(n<=0)throw Error('Truncated receipt archive member');off+=n;}
  const end=fs.fstatSync(fd);
  if(end.size!==st.size||end.ino!==st.ino||end.dev!==st.dev)
   throw Error('Receipt archive changed during reading');
  return bytes;
 }finally{fs.closeSync(fd);}
}
function syncDir(dir){
 const fd=fs.openSync(dir,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY);
 try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
}
function writeOne(file,buffer){
 const fd=fs.openSync(file,fs.constants.O_CREAT|fs.constants.O_EXCL|
 fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);
 try{
  let off=0;while(off<buffer.length){const n=fs.writeSync(fd,buffer,off,buffer.length-off,off);
   if(n<=0)throw Error('Short receipt archive write');off+=n;}
  fs.fsyncSync(fd);
 }finally{fs.closeSync(fd);}
}
function validateInputs(proposalBytes,receipts,trusts,ctx,spent=[]){
 const verified=verifyReceipts(proposalBytes,receipts,trusts,ctx,spent);
 const manifest={schema:'palaco.citadel.atelier.receipt-evidence-manifest/1',
  proposal_id:verified.proposal_id,proposal_sha256:sha(proposalBytes),
  destination_archive:verified.destination_archive,
  proposed_head_sha256:verified.proposed_head_sha256,
  receipts:verified.receipts,
  files:[
   {name:FILES[0],sha256:sha(proposalBytes),size:proposalBytes.length},
   {name:FILES[1],sha256:sha(receipts[0]),size:receipts[0].length},
   {name:FILES[2],sha256:sha(receipts[1]),size:receipts[1].length}],
  decision:'HOLD',publication:'DENY',release_approved:false,
  evidence_usable:false,remote_custody_proven:false,limitation:LIMIT};
 return {verified,manifest,manifestBytes:canonical(manifest)};
}
function inspect(dir,trusts,ctx,spent=[]){
 const st=fs.lstatSync(dir);if(!st.isDirectory()||st.isSymbolicLink())
  throw Error('Unsafe receipt evidence directory');
 const entries=fs.readdirSync(dir).sort();
 if(JSON.stringify(entries)!==JSON.stringify([...FILES].sort()))
  throw Error('Missing or extraneous receipt evidence files');
 const proposal=safeRead(path.join(dir,FILES[0]),30000);
 const receipts=[safeRead(path.join(dir,FILES[1]),16000),
  safeRead(path.join(dir,FILES[2]),16000)];
 const manifestBytes=safeRead(path.join(dir,FILES[3]),30000);
 let m;try{m=JSON.parse(manifestBytes.toString('utf8'));}
 catch{throw Error('Malformed receipt evidence manifest');}
 const expected=validateInputs(proposal,receipts,trusts,ctx,spent);
 if(!manifestBytes.equals(expected.manifestBytes)||!exact(m,Object.keys(expected.manifest)))
  throw Error('Altered or noncanonical receipt evidence manifest');
 const name=path.basename(dir);
 if(!DIR.test(name)||name!=='receipt-'+expected.verified.proposal_id)
  throw Error('Receipt archive directory is not bound to proposal ID');
 return {manifest:m,manifest_sha256:sha(manifestBytes),
  verified:expected.verified,proposal,receipts};
}
function archive(root,proposal,receipts,trusts,ctx,options={}){
 const rootStat=fs.lstatSync(root);
 if(!rootStat.isDirectory()||rootStat.isSymbolicLink())
  throw Error('Unsafe receipt evidence root');
 const parent=fs.realpathSync(root),lock=path.join(parent,'.receipt-archive-lock');
 fs.mkdirSync(lock,{mode:0o700}); // exclusive lock; never reclaim someone else's lock
 try{
  const names=fs.readdirSync(parent);
  if(names.some(n=>n.startsWith('.prepare-')))throw Error('Unresolved quarantined receipt archive');
  if(names.some(n=>n!=='.receipt-archive-lock'&&!DIR.test(n)))
   throw Error('Unexpected file in receipt archive root');
  const usedReceipts=[];
  for(const name of names.filter(n=>DIR.test(n))){
   const history=inspect(path.join(parent,name),trusts,ctx);
   for(const v of history.verified.receipts){
    if(usedReceipts.includes(v.receipt_id))
     throw Error('Repeated receipt across existing archives');
    usedReceipts.push(v.receipt_id);
   }
  }
  const evidence=validateInputs(proposal,receipts,trusts,ctx,usedReceipts);
  const target=path.join(parent,'receipt-'+evidence.verified.proposal_id);
  if(fs.existsSync(target))throw Error('Repeated proposal evidence archive');
  const stage=path.join(parent,'.prepare-receipt-'+evidence.verified.proposal_id);
  fs.mkdirSync(stage,{mode:0o700});
  writeOne(path.join(stage,FILES[0]),proposal);
  if(options.failAfterProposal)throw Error('Injected interrupted receipt archive');
  writeOne(path.join(stage,FILES[1]),receipts[0]);
  writeOne(path.join(stage,FILES[2]),receipts[1]);
  writeOne(path.join(stage,FILES[3]),evidence.manifestBytes);
  syncDir(stage);
  // Temporary directory has a different prefix, so validate by direct contents,
  // and revalidate the committed directory with full cryptographic checks.
  for(let i=0;i<3;i++){
   const stored=safeRead(path.join(stage,FILES[i]),i?16000:30000);
   if(!stored.equals(i?receipts[i-1]:proposal))throw Error('Staged receipt byte mismatch');
  }
  if(!safeRead(path.join(stage,FILES[3]),30000).equals(evidence.manifestBytes))
   throw Error('Staged receipt manifest mismatch');
  if(options.failBeforeRename)throw Error('Injected pre-commit archive interruption');
  fs.renameSync(stage,target);
  syncDir(parent);
  const checked=inspect(target,trusts,ctx,usedReceipts);
  return {directory:target,manifest:checked.manifest,
   manifest_sha256:checked.manifest_sha256,decision:'HOLD',
   publication:'DENY',release_approved:false,remote_custody_proven:false};
 }finally{
  // Failures retain prepare directory for manual forensics, never silently promoted.
  fs.rmdirSync(lock);
 }
}
module.exports={archive,inspect,validateInputs,LIMIT};
