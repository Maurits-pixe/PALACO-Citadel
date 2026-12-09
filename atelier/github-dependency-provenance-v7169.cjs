'use strict';
// Diagnostic source closure for standard CommonJS loads, not a hostile-code sandbox.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),Module=require('node:module');
const {execFileSync}=require('node:child_process');
const BASELINE='865759359c6938133546dcb233c1be45c3d788ae',MAX_FILES=512,MAX_FILE=512*1024,MAX_TOTAL=16*1024*1024;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const digest=(kind,x)=>sha('PALACO-CITADEL-DEPENDENCY-PROVENANCE-V7169\0'+kind+'\0'+JSON.stringify(x));
const filename=n=>typeof n==='string'&&/^[A-Za-z0-9_-]+\.cjs$/.test(n);
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exactBytes(file){
 const pre=fs.lstatSync(file,{bigint:true});assert.ok(pre.isFile()&&pre.size>0n&&pre.size<=BigInt(MAX_FILE),'Invalid dependency file');
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{
  const a=fs.fstatSync(fd,{bigint:true});assert.ok(a.isFile()&&a.size>0n&&a.size<=BigInt(MAX_FILE),'Invalid dependency size');
  const bytes=Buffer.alloc(Number(a.size));let off=0;
  while(off<bytes.length){const n=fs.readSync(fd,bytes,off,bytes.length-off,null);assert.ok(n>0,'Truncated dependency');off+=n;}
  const b=fs.fstatSync(fd,{bigint:true}),last=fs.lstatSync(file,{bigint:true});
  for(const k of ['dev','ino','size','mtimeNs','ctimeNs']){assert.equal(pre[k],a[k],'Dependency changed before read');assert.equal(a[k],b[k],'Dependency changed during read');assert.equal(a[k],last[k],'Dependency path changed');}
  return bytes;
 }finally{fs.closeSync(fd);}
}
function buildManifest(directory){
 const root=fs.realpathSync(directory),git=args=>execFileSync('git',['-C',root,...args],{encoding:'utf8',maxBuffer:2*1024*1024,timeout:10000});
 assert.equal(git(['rev-parse','HEAD']).trim(),BASELINE,'Wrong baseline revision');
 const rows=[];let total=0;
 for(const line of git(['ls-tree','-z',BASELINE+':atelier']).split('\0').filter(Boolean)){
  const m=/^(100644|100755) blob ([a-f0-9]{40})\t([^\n]+)$/.exec(line);
  if(!m||!filename(m[3]))continue;
  const bytes=exactBytes(path.join(root,'atelier',m[3]));
  const blob=crypto.createHash('sha1').update('blob '+bytes.length+'\0').update(bytes).digest('hex');
  assert.equal(blob,m[2],'Baseline working bytes differ from Git object');
  total+=bytes.length;assert.ok(total<=MAX_TOTAL&&rows.length<MAX_FILES,'Manifest budget');
  rows.push({name:m[3],git_blob:blob,sha256:sha(bytes),bytes:bytes.length});
 }
 rows.sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
 assert.ok(rows.length>0,'Empty dependency manifest');
 return Object.freeze({baseline:BASELINE,rows:Object.freeze(rows.map(Object.freeze)),manifest_sha256:digest('manifest',rows)});
}
function installGuard(manifest,directory=__dirname){
 const root=fs.realpathSync(directory),pins=new Map(manifest.rows.map(r=>[r.name,r])),loaded=new Map();
 const originalLoad=Module._load,originalExtension=Module._extensions['.cjs'];
 assert.equal(typeof originalLoad,'function');
 function checked(file){
  assert.equal(path.dirname(file),root,'Dependency outside pinned Atelier root');
  const name=path.basename(file),pin=pins.get(name);
  assert.ok(filename(name)&&pin,'Unpinned local dependency');
  const bytes=exactBytes(file);
  assert.equal(bytes.length,pin.bytes,'Dependency byte count mismatch');assert.equal(sha(bytes),pin.sha256,'Dependency SHA-256 mismatch: '+name);
  return {pin,bytes};
 }
 Module._load=function(request,parent,isMain){
  if(Module.isBuiltin(request))return Reflect.apply(originalLoad,this,[request,parent,isMain]);
  const resolved=Module._resolveFilename(request,parent,isMain);
  assert.ok(typeof resolved==='string'&&path.dirname(resolved)===root&&pins.has(path.basename(resolved)),'Unpinned module resolution');
  if(Module._cache[resolved])assert.ok(loaded.has(path.basename(resolved)),'Unmeasured preloaded dependency');
  return Reflect.apply(originalLoad,this,[request,parent,isMain]);
 };
 Module._extensions['.cjs']=function(module,file){
  const {pin,bytes}=checked(file);
  const source=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
  loaded.set(pin.name,pin);
  return module._compile(source,file);
 };
 return Object.freeze({report(){
  const rows=[...loaded.values()].sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
  return {baseline:BASELINE,manifest_sha256:manifest.manifest_sha256,loaded:rows,loaded_sha256:digest('loaded',rows)};
 },restore(){Module._load=originalLoad;if(originalExtension)Module._extensions['.cjs']=originalExtension;else delete Module._extensions['.cjs'];}});
}
function validateClosure(report,manifest,directory=__dirname){
 assert.deepEqual(Object.keys(report).sort(),['baseline','manifest_sha256','loaded','loaded_sha256'].sort());
 assert.equal(report.baseline,BASELINE);assert.equal(report.manifest_sha256,manifest.manifest_sha256);
 assert.ok(Array.isArray(report.loaded)&&report.loaded.length>0&&report.loaded.length<=MAX_FILES,'Loaded dependency budget');
 const pins=new Map(manifest.rows.map(r=>[r.name,r]));let last='';
 for(const row of report.loaded){
  assert.ok(filename(row.name)&&row.name>last,'Unordered or duplicate dependency');
  assert.deepEqual(row,pins.get(row.name),'Unknown dependency measurement');
  assert.equal(sha(exactBytes(path.join(directory,row.name))),row.sha256,'Parent dependency bytes differ');last=row.name;
 }
 for(const name of ['github-execution-worker-v7168.cjs','github-context-worker-v7167.cjs','github-receipt-witness-history-checkpoint-publication-receipts.cjs'])assert.ok(report.loaded.some(r=>r.name===name),'Missing required dependency');
 assert.equal(report.loaded_sha256,digest('loaded',report.loaded),'Loaded closure digest mismatch');
 return report.loaded.length;
}
function envelopeFor(receipt,closure){const body={schema:'palaco.citadel.dependency-execution-evidence/1',receipt,closure,authorization:'DENY',release_approved:false};return {...body,evidence_sha256:digest('evidence',body)};}
function verifyWitness(envelope,{publicKeyPem,spki_sha256,signature}){
 assert.deepEqual(envelope,envelopeFor(envelope.receipt,envelope.closure),'Evidence digest mismatch');
 assert.ok(hex(spki_sha256),'External witness SPKI pin required');
 const key=crypto.createPublicKey(publicKeyPem);assert.equal(key.asymmetricKeyType,'ed25519');
 assert.equal(sha(key.export({format:'der',type:'spki'})),spki_sha256,'Witness key pin mismatch');
 assert.ok(typeof signature==='string'&&/^[A-Za-z0-9_-]{86}$/.test(signature),'Invalid witness signature encoding');
 const sig=Buffer.from(signature,'base64url');assert.equal(sig.length,64);assert.equal(sig.toString('base64url'),signature);
 assert.ok(crypto.verify(null,Buffer.from('PALACO-CITADEL-EXTERNAL-EXECUTION-WITNESS-V7169\0'+envelope.evidence_sha256),key,sig),'Witness signature rejected');
 return {signature_verified:true,execution_truth_verified:false,independent_authority_verified:false,authorization:'DENY',release_approved:false};
}
module.exports={BASELINE,MAX_FILES,sha,digest,buildManifest,installGuard,validateClosure,envelopeFor,verifyWitness};
