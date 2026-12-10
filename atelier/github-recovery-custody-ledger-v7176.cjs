'use strict';
// Append-only, single-host POSIX recovery custody journal. No automatic repair.
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {verifyRecoveryAttestation}=require('./github-constitutional-recovery-v7175.cjs');
const FILE='constitutional-recovery-ledger-v7176.jsonl',LOCK='constitutional-recovery-ledger-v7176.lock';
const TOKEN=Buffer.from('PALACO v7.176 DRAFT / HOLD / DENY\n'),SCHEMA='palaco.citadel.constitutional-recovery-ledger-entry/1';
const DOMAIN='PALACO-CITADEL-RECOVERY-CUSTODY-LEDGER-V7176\0',MAX_ENTRIES=10000,MAX_LINE=128*1024,MAX_TOTAL=16*1024*1024;
const sha=b=>crypto.createHash('sha256').update(b).digest('hex'),digest=x=>sha(DOMAIN+JSON.stringify(x));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x),id=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{1,96}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain ledger record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected ledger fields');}
function directoryFor(directory){assert.equal(typeof directory,'string');assert.ok(fs.constants.O_NOFOLLOW);const d=path.resolve(directory),s=fs.lstatSync(d);assert.ok(s.isDirectory()&&!s.isSymbolicLink(),'Invalid ledger directory');return d;}
function stat(file){try{return fs.lstatSync(file,{bigint:true});}catch(e){if(e.code==='ENOENT')return null;throw e;}}
function regular(s){assert.ok(s&&s.isFile()&&s.nlink===1n,'Invalid ledger file');}
function syncDir(d){const fd=fs.openSync(d,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);try{fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
function readExact(file){
 const s=stat(file);regular(s);assert.ok(s.size<=BigInt(MAX_TOTAL),'Ledger size limit');
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{const a=fs.fstatSync(fd,{bigint:true});assert.ok(a.isFile()&&a.nlink===1n&&a.size<=BigInt(MAX_TOTAL));
  const b=Buffer.alloc(Number(a.size));let off=0;while(off<b.length){const n=fs.readSync(fd,b,off,b.length-off,off);assert.ok(n>0,'Truncated ledger');off+=n;}
  const z=fs.fstatSync(fd,{bigint:true}),last=fs.lstatSync(file,{bigint:true});
  for(const k of ['dev','ino','size','mtimeNs','ctimeNs']){assert.equal(z[k],a[k],'Ledger changed while reading');assert.equal(last[k],a[k],'Ledger path changed');}return b;
 }finally{fs.closeSync(fd);}
}
function validateAnchors(a){exact(a,['storage_id','genesis_sha256','head_sha256','floor_sequence','floor_sha256']);
 assert.ok(id(a.storage_id)&&hex(a.genesis_sha256)&&hex(a.head_sha256)&&hex(a.floor_sha256),'Invalid external ledger anchor');
 assert.ok(Number.isSafeInteger(a.floor_sequence)&&a.floor_sequence>=0&&a.floor_sequence<=MAX_ENTRIES,'Invalid ledger floor');return a;}
function body({storage_id,sequence,previous_sha256,attestation}){return {schema:SCHEMA,storage_id,sequence,previous_sha256,recovery_id:attestation.recovery_id,
 recovery_sha256:attestation.recovery_sha256,snapshot_sha256:attestation.snapshot_sha256,history_head_sha256:attestation.head_sha256,
 lock_present:attestation.lock_present,lock_sha256:attestation.lock_sha256,lock_byte_count:attestation.lock_byte_count,
 witness_roster_sha256:attestation.recovery_witness_roster_sha256};}
function signed(b){return {...b,entry_sha256:digest(b)};}
function decode(raw){
 assert.ok(Buffer.isBuffer(raw)&&raw.length>0&&raw.length<=MAX_TOTAL,'Ledger byte budget');
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw);assert.ok(text.endsWith('\n'),'Incomplete ledger tail');
 const lines=text.slice(0,-1).split('\n');assert.ok(lines.length<=MAX_ENTRIES,'Ledger entry budget');
 const entries=lines.map(line=>{assert.ok(Buffer.byteLength(line)<=MAX_LINE);const e=JSON.parse(line);
  exact(e,['schema','storage_id','sequence','previous_sha256','recovery_id','recovery_sha256','snapshot_sha256','history_head_sha256','lock_present','lock_sha256','lock_byte_count','witness_roster_sha256','entry_sha256']);
  const {entry_sha256,...b}=e;assert.equal(entry_sha256,digest(b),'Ledger entry digest mismatch');assert.equal(e.schema,SCHEMA);
  assert.ok(id(e.storage_id)&&Number.isSafeInteger(e.sequence)&&e.sequence>=1&&id(e.recovery_id));
  for(const k of ['previous_sha256','recovery_sha256','snapshot_sha256','history_head_sha256','witness_roster_sha256'])assert.ok(hex(e[k]));
  assert.ok(typeof e.lock_present==='boolean'&&Number.isSafeInteger(e.lock_byte_count)&&e.lock_byte_count>=0);
  assert.ok(e.lock_present?hex(e.lock_sha256):e.lock_sha256===null&&e.lock_byte_count===0,'Invalid lock state');return e;});
 assert.equal(entries.map(e=>JSON.stringify(e)).join('\n')+'\n',text,'Noncanonical ledger encoding');return entries;
}
function verifyLedger({directory,anchors,attestations}){
 const dir=directoryFor(directory),a=validateAnchors(anchors),file=path.join(dir,FILE),lock=stat(path.join(dir,LOCK));
 if(lock){regular(lock);const raw=readExact(path.join(dir,LOCK));assert.deepEqual(raw,TOKEN,'Unknown writer lock contents');}
 const stored=stat(file),entries=stored?decode(readExact(file)):[];
 assert.ok(Array.isArray(attestations)&&attestations.length===entries.length,'Every historical attestation must be reverified');
 let head=a.genesis_sha256,floor=a.floor_sequence===0?a.genesis_sha256:null;const spent=new Set();
 assert.ok(a.floor_sequence<=entries.length,'Future external rollback floor');
 for(let i=0;i<entries.length;i++){
  const e=entries[i];assert.equal(e.storage_id,a.storage_id,'Storage identity mismatch');assert.equal(e.sequence,i+1);assert.equal(e.previous_sha256,head,'Ledger predecessor mismatch');
  const att=verifyRecoveryAttestation(attestations[i]);
  for(const k of ['recovery_id','recovery_sha256','snapshot_sha256'])assert.equal(att[k],e[k],'Recovery attestation mismatch');
  assert.equal(att.head_sha256,e.history_head_sha256);assert.equal(att.lock_present,e.lock_present);assert.equal(att.lock_sha256,e.lock_sha256);
  assert.equal(att.lock_byte_count,e.lock_byte_count);assert.equal(att.recovery_witness_roster_sha256,e.witness_roster_sha256);
  assert.equal(att.storage_id,a.storage_id,'Storage identity mismatch');assert.ok(!spent.has(e.recovery_id),'Recovery receipt replay');spent.add(e.recovery_id);
  head=e.entry_sha256;if(e.sequence===a.floor_sequence)floor=head;
 }
 assert.equal(head,a.head_sha256,'External ledger head mismatch');
 assert.equal(a.floor_sequence===0?a.genesis_sha256:floor,a.floor_sha256,'External ledger floor mismatch');
 return Object.freeze({entries,head_sha256:head,sequence:entries.length,floor_sequence:a.floor_sequence,lock_present:!!lock,
  all_historical_attestations_reverified:true,append_only_history_verified:true,durable_external_anti_rollback_verified:false,
  independent_custody_organizations_verified:false,authorization:'DENY',release_approved:false,lock_clearance_approved:false});
}
function append({directory,anchors,attestations,attestationInput,expected_recovery_sha256}){
 const dir=directoryFor(directory),a=validateAnchors(anchors),file=path.join(dir,FILE),lock=path.join(dir,LOCK);
 assert.ok(hex(expected_recovery_sha256),'External recovery digest required');
 const att=verifyRecoveryAttestation(attestationInput);assert.equal(att.recovery_sha256,expected_recovery_sha256);
 assert.equal(att.storage_id,a.storage_id,'Storage identity mismatch');
 const fd=fs.openSync(lock,fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_WRONLY|fs.constants.O_NOFOLLOW,0o600);let success=false;
 try{
  fs.writeFileSync(fd,TOKEN);fs.fsyncSync(fd);syncDir(dir);
  const old=verifyLedger({directory:dir,anchors:a,attestations});
  assert.ok(old.lock_present,'Writer lock disappeared');assert.ok(old.sequence<MAX_ENTRIES,'Ledger capacity');
  assert.ok(!old.entries.some(e=>e.recovery_id===att.recovery_id),'Duplicate recovery ID');
  const entry=signed(body({storage_id:a.storage_id,sequence:old.sequence+1,previous_sha256:old.head_sha256,attestation:att}));
  const line=Buffer.from(JSON.stringify(entry)+'\n');assert.ok(line.length<=MAX_LINE,'Ledger line budget');
  assert.ok((stat(file)?.size??0n)+BigInt(line.length)<=BigInt(MAX_TOTAL),'Ledger total budget');
  const out=fs.openSync(file,fs.constants.O_WRONLY|fs.constants.O_APPEND|fs.constants.O_CREAT|fs.constants.O_NOFOLLOW,0o600);
  try{regular(fs.fstatSync(out,{bigint:true}));let off=0;while(off<line.length){const n=fs.writeSync(out,line,off,line.length-off);assert.ok(n>0,'Short ledger write');off+=n;}fs.fsyncSync(out);}finally{fs.closeSync(out);}
  const next=verifyLedger({directory:dir,anchors:{...a,head_sha256:entry.entry_sha256},attestations:[...attestations,attestationInput]});
  assert.equal(next.sequence,old.sequence+1);success=true;
  return Object.freeze({entry,head_sha256:next.head_sha256,sequence:next.sequence,authorization:'DENY',release_approved:false});
 }finally{fs.closeSync(fd);if(success){fs.unlinkSync(lock);syncDir(dir);}}
}
module.exports={FILE,LOCK,TOKEN,MAX_ENTRIES,MAX_LINE,MAX_TOTAL,body,signed,decode,verifyLedger,append};
