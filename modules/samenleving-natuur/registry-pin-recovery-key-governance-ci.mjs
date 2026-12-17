// v39 CI-only key succession for one externally pinned archive checkpoint.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {existsSync} from 'node:fs';
import {verifyEncryptedArchive} from './registry-pin-encrypted-historical-archive-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max=262144){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('TRANSPORT_LIMIT');return JSON.parse(s);}
function publicKey(pem,pin){const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(k.export({type:'spki',format:'der'}))!==pin)throw Error('KEY_PIN');return k;}
function sigCheck(k,p,s){if(typeof s!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(s))throw Error('SIGNATURE');const b=Buffer.from(s,'base64url');if(b.length!==64||b.toString('base64url')!==s||!verify('sha256',Buffer.from(p),{key:k,dsaEncoding:'ieee-p1363'},b))throw Error('SIGNATURE');}
export function openRecoveryGovernance(path,configText,initialize=false){
 gate();if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 const c=parse(configText),initial=parse(c.initialConfig),q=parse(initial.archiveConfig),u=parse(q.custodyConfig),h=parse(u.handoffConfig),a=parse(h.availabilityConfig),p=parse(a.publicationConfig),v=parse(p.portableConfig),t=parse(v.trustText);
 const fixed=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,v.reviewerPin,v.witnessPin,v.anchorPin,v.journalPin,v.custodyPin,v.quarantineWitnessPin,p.publisherPin,a.readerPin,h.observerPin,u.custodianPin,q.archivistPin,c.governorPin];
 if(![...fixed,c.archiveDigest,c.initialEnvelopeDigest,c.custodyHead,c.floorHead].every(hex)||new Set(fixed).size!==18||!Number.isSafeInteger(c.custodyRevision)||c.custodyRevision<1||c.custodyRevision>100||!Number.isSafeInteger(c.floorRevision)||c.floorRevision<0||c.floorRevision>=c.custodyRevision)throw Error('TRUST_CONTEXT');
 const governor=publicKey(c.governorPem,c.governorPin);
 function descriptor(text){
 const x=parse(text);
 if(!x||Object.keys(x).sort().join(',')!=='archiveConfig,encryptionCommitment,recoveryPem,recoveryPin'||x.archiveConfig!==initial.archiveConfig||![x.recoveryPin,x.encryptionCommitment].every(hex)||new Set([...fixed,x.recoveryPin,x.encryptionCommitment]).size!==20)throw Error('ROLE_CONFLICT');
 return {text,pin:x.recoveryPin,commitment:x.encryptionCommitment,key:publicKey(x.recoveryPem,x.recoveryPin)};
 }
 const root=descriptor(c.initialConfig);
 const identity=hash(JSON.stringify(['PALACO-CITADEL-RECOVERY-GOVERNANCE-IDENTITY-V39',hash(c.initialConfig),...fixed,c.custodyRevision,c.custodyHead,c.floorRevision,c.floorHead,c.archiveDigest,c.initialEnvelopeDigest]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-RECOVERY-GOVERNANCE-GENESIS-V39',identity]));
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');if(initialize&&existsSync(path))throw Error('JOURNAL_EXISTS');
 const db=new DatabaseSync(path);
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE governance_v39_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE governance_v39_records(epoch INTEGER PRIMARY KEY,transition TEXT NOT NULL,receipt TEXT NOT NULL,head TEXT NOT NULL);');db.prepare('INSERT INTO governance_v39_identity VALUES(1,?)').run(identity);},true);
 if(db.prepare('SELECT identity FROM governance_v39_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 function proof(desc,text,keyHex,expectedDigest){
 if(typeof text!=='string'||Buffer.byteLength(text)>90*1024*1024||hash(text)!==expectedDigest)throw Error('ENVELOPE_CONFLICT');
 const r=verifyEncryptedArchive(text,desc.text,keyHex,c.custodyRevision,c.custodyHead,c.floorRevision,c.floorHead);
 if(r.state!=='VERIFIED_ENCRYPTED_ARCHIVE_EVIDENCE_ONLY'||r.archiveDigest!==c.archiveDigest)throw Error('ARCHIVE_CONFLICT');
 return r;
 }
 function transition(prior,used,text){
 const r=parse(text);
 if(!r||Object.keys(r).sort().join(',')!=='action,envelopeDigest,nextConfig,reason'||prior.active===null||prior.epoch>=100)throw Error('TRANSITION_CONTEXT');
 let next=null;
 if(r.action==='ROTATE'){
 if(r.reason!==null||!hex(r.envelopeDigest))throw Error('ROTATION_CONTEXT');
 next=descriptor(r.nextConfig);
 if(used.has(next.pin)||used.has(next.commitment)||next.pin===next.commitment)throw Error('RETIRED_KEY_REUSE');
 }else if(r.action==='REVOKE'){
 if(r.nextConfig!==null||r.envelopeDigest!==null||!['COMPROMISE','RETIREMENT','CUSTODY_LOSS'].includes(r.reason))throw Error('REVOCATION_CONTEXT');
 }else throw Error('ACTION');
 const epoch=prior.epoch+1,transitionDigest=hash(text);
 const payload=JSON.stringify(['PALACO-CITADEL-RECOVERY-GOVERNANCE-TRANSITION-V39',identity,epoch,prior.head,prior.active.pin,prior.active.commitment,prior.envelopeDigest,r.action,next?.pin??null,next?.commitment??null,r.envelopeDigest,r.reason,transitionDigest]);
 return {epoch,previous:prior.head,next,action:r.action,envelopeDigest:r.envelopeDigest,transitionDigest,payload};
 }
 function authenticate(prior,i,text){
 const r=parse(text,4096);
 if(!r||Object.keys(r).sort().join(',')!=='governorSignature,newSignature,oldSignature'||typeof r.governorSignature!=='string')throw Error('RECEIPT_CONTEXT');
 sigCheck(governor,i.payload,r.governorSignature);
 if(i.action==='ROTATE'){sigCheck(prior.active.key,i.payload,r.oldSignature);sigCheck(i.next.key,i.payload,r.newSignature);}
 else if(r.oldSignature!==null||r.newSignature!==null)throw Error('REVOCATION_SIGNATURES');
 return hash(JSON.stringify([i.payload,r.governorSignature,r.oldSignature,r.newSignature]));
 }
 function scan(){
 const ids=db.prepare('SELECT * FROM governance_v39_identity LIMIT 2').all();if(ids.length!==1||ids[0].singleton!==1||ids[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 let prior={epoch:0,head:genesis,active:root,envelopeDigest:c.initialEnvelopeDigest},bytes=0;const used=new Set([...fixed,root.pin,root.commitment]),retired=[];
 for(const r of db.prepare('SELECT * FROM governance_v39_records ORDER BY epoch').iterate()){
 if((bytes+=Buffer.byteLength(r.transition)+Buffer.byteLength(r.receipt))>16*1024*1024)throw Error('LEDGER_LIMIT');
 const i=transition(prior,used,r.transition),head=authenticate(prior,i,r.receipt);
 if(r.epoch!==i.epoch||r.head!==head)throw Error('LEDGER_CONFLICT');
 retired.push(prior.active.pin,prior.active.commitment);
 if(i.next){used.add(i.next.pin);used.add(i.next.commitment);}
 prior={epoch:i.epoch,head,active:i.next,envelopeDigest:i.envelopeDigest};
 }return {prior,used,retired,bytes};
 }
 function current(epoch,head){const s=scan();if(s.prior.epoch!==epoch||s.prior.head!==head)throw Error('EXTERNAL_FLOOR');return s;}
 function describe(i){return {epoch:i.epoch,previous:i.previous,action:i.action,transitionDigest:i.transitionDigest,receiptPayload:i.payload,nextRecoveryPin:i.next?.pin??null,envelopeDigest:i.envelopeDigest,identity,authorization:'DENY'};}
 function prepare(epoch,head,transitionText){try{gate();return tx(()=>{const s=current(epoch,head),i=transition(s.prior,s.used,transitionText);return {state:'PREPARED_RECOVERY_GOVERNANCE_EVIDENCE_ONLY',...describe(i)};});}catch{return deny('PREPARE_FAILURE');}}
 function commit(epoch,head,transitionText,receiptText,envelopeText=null,keyHex=null){try{gate();return tx(()=>{
 const s=current(epoch,head),i=transition(s.prior,s.used,transitionText),nextHead=authenticate(s.prior,i,receiptText);
 if(i.next)proof(i.next,envelopeText,keyHex,i.envelopeDigest);else if(envelopeText!==null||keyHex!==null)throw Error('REVOCATION_INPUT');
 if(s.bytes+Buffer.byteLength(transitionText)+Buffer.byteLength(receiptText)>16*1024*1024)throw Error('LEDGER_LIMIT');
 db.prepare('INSERT INTO governance_v39_records VALUES(?,?,?,?)').run(i.epoch,transitionText,receiptText,nextHead);
 return {state:i.next?'COMMITTED_KEY_ROTATION_EVIDENCE_ONLY':'COMMITTED_TERMINAL_REVOCATION_EVIDENCE_ONLY',...describe(i),head:nextHead};
 },true);}catch{return deny('COMMIT_FAILURE');}}
 function inspect(epoch,head){try{gate();return tx(()=>{const {prior,retired}=current(epoch,head);return {state:'VERIFIED_RECOVERY_GOVERNANCE_EVIDENCE_ONLY',epoch:prior.epoch,head:prior.head,activeRecoveryPin:prior.active?.pin??null,activeEncryptionCommitment:prior.active?.commitment??null,envelopeDigest:prior.envelopeDigest,retired,identity,authorization:'DENY'};});}catch{return deny('INSPECT_FAILURE');}}
 function verifyRecovery(epoch,head,envelopeText,keyHex){try{gate();return tx(()=>{
 const {prior}=current(epoch,head);if(!prior.active)return deny('RECOVERY_REVOKED');
 const r=proof(prior.active,envelopeText,keyHex,prior.envelopeDigest);
 return {...r,state:'VERIFIED_GOVERNED_RECOVERY_EVIDENCE_ONLY',epoch:prior.epoch,governanceHead:prior.head,governanceIdentity:identity,authorization:'DENY'};
 });}catch{return deny('RECOVERY_FAILURE');}}
 return Object.freeze({identity,genesis,prepare,commit,inspect,verifyRecovery,close:()=>db.close()});
}
