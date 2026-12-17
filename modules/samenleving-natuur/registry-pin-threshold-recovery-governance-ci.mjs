// v40 CI-only 9-of-12 quorum governance for one pinned archive checkpoint.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {pinnedExternalAnchorConfig,readExternalAnchorGate} from './registry-pin-mandatory-external-anchor-proof-ci.mjs';
import {readRecoveryExecutionWitness} from './registry-pin-recovery-execution-witness-ci.mjs';
import {verifyPortableRecoveryCustody} from './registry-pin-portable-recovery-custody-ci.mjs';
import {executionFreshnessScope,readExecutionFreshness,readAbandonedFreshness,MAX_FRESH_PERMIT} from './registry-pin-execution-freshness-proof-ci.mjs';
import {readPortableRevocationAnchor,MAX_ANCHORED_PERMIT} from './registry-pin-portable-revocation-anchor-ci.mjs';
import {existsSync} from 'node:fs';
import {verifyEncryptedArchive} from './registry-pin-encrypted-historical-archive-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function gate(){if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');}
function parse(s,max=262144){if(typeof s!=='string'||Buffer.byteLength(s)>max)throw Error('TRANSPORT_LIMIT');return JSON.parse(s);}
function publicKey(pem,pin){const k=createPublicKey(pem);if(k.asymmetricKeyType!=='ec'||k.asymmetricKeyDetails?.namedCurve!=='prime256v1'||hash(k.export({type:'spki',format:'der'}))!==pin)throw Error('KEY_PIN');return k;}
function sigCheck(k,p,s){if(typeof s!=='string'||!/^[A-Za-z0-9_-]{86}$/.test(s))throw Error('SIGNATURE');const b=Buffer.from(s,'base64url');if(b.length!==64||b.toString('base64url')!==s||!verify('sha256',Buffer.from(p),{key:k,dsaEncoding:'ieee-p1363'},b))throw Error('SIGNATURE');}
export function openThresholdRecoveryGovernance(path,configText,initialize=false,readOnly=false){
 if(typeof readOnly!=='boolean'||initialize&&readOnly)throw Error('READ_ONLY_MODE');
 gate();if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 const c=parse(configText),initial=parse(c.initialConfig),q=parse(initial.archiveConfig),u=parse(q.custodyConfig),h=parse(u.handoffConfig),a=parse(h.availabilityConfig),p=parse(a.publicationConfig),v=parse(p.portableConfig),t=parse(v.trustText);
 const fixed=[t.issuerPin,t.authorityPin,t.attestorPin,t.sealPin,t.witnessPin,t.reviewerPin,v.reviewerPin,v.witnessPin,v.anchorPin,v.journalPin,v.custodyPin,v.quarantineWitnessPin,p.publisherPin,a.readerPin,h.observerPin,u.custodianPin,q.archivistPin];
 if(![...fixed,c.archiveDigest,c.initialEnvelopeDigest,c.custodyHead,c.floorHead].every(hex)||new Set(fixed).size!==17||!Number.isSafeInteger(c.custodyRevision)||c.custodyRevision<1||c.custodyRevision>100||!Number.isSafeInteger(c.floorRevision)||c.floorRevision<0||c.floorRevision>=c.custodyRevision)throw Error('TRUST_CONTEXT');
 const THRESHOLD=9,ROSTER_SIZE=12;
 function roster(list){
 if(!Array.isArray(list)||list.length!==ROSTER_SIZE)throw Error('ROSTER_SIZE');
 const result=new Map();let previous='';
 for(const member of list){
 if(!member||Object.keys(member).sort().join(',')!=='pem,pin'||!hex(member.pin)||member.pin<=previous||fixed.includes(member.pin))throw Error('ROSTER_CONTEXT');
 result.set(member.pin,publicKey(member.pem,member.pin));previous=member.pin;
 }
 return result;
 }
 const initialRoster=roster(c.roster);
 function rosterDigest(r){return hash(JSON.stringify([...r.keys()]));}
 function quorum(r,payload,signatures){
 if(!Array.isArray(signatures)||signatures.length<THRESHOLD||signatures.length>ROSTER_SIZE)throw Error('QUORUM_SIZE');
 let previous='';
 for(const s of signatures){
 if(!s||Object.keys(s).sort().join(',')!=='pin,signature'||!hex(s.pin)||s.pin<=previous||!r.has(s.pin))throw Error('QUORUM_MEMBER');
 sigCheck(r.get(s.pin),payload,s.signature);previous=s.pin;
 }
 }
 function descriptor(text){
 const x=parse(text);
 if(!x||Object.keys(x).sort().join(',')!=='archiveConfig,encryptionCommitment,recoveryPem,recoveryPin'||x.archiveConfig!==initial.archiveConfig||![x.recoveryPin,x.encryptionCommitment].every(hex)||new Set([...fixed,x.recoveryPin,x.encryptionCommitment]).size!==fixed.length+2)throw Error('ROLE_CONFLICT');
 return {text,pin:x.recoveryPin,commitment:x.encryptionCommitment,key:publicKey(x.recoveryPem,x.recoveryPin)};
 }
 const policy=c.writerPolicy??null;
 let writer=null,coWriter=null,cancellationAttestor=null;
 const dual=policy!==null&&Object.hasOwn(policy,'coWriterPin');
 const cancellable=dual&&policy.cancellation===true;
 const anchored=cancellable&&Object.hasOwn(policy,'anchorKeys');
 const anchorPins=anchored?policy.anchorKeys.map(a=>a.pin):[];
 const fresh=anchored&&Object.hasOwn(policy,'freshnessKeys');
 const freshPins=fresh?policy.freshnessKeys.map(a=>a.pin):[];
 const rotating=fresh&&policy.rotateFreshness===true;
 const fenced=fresh&&policy.abandonmentFence===true;
 const recovery=fenced&&policy.recoveryGate===true;
 const witnessed=recovery&&Object.hasOwn(policy,'recoveryWitnessKeys');
 const recoveryWitnessPins=witnessed?policy.recoveryWitnessKeys.map(a=>a.pin):[];
 const external=witnessed&&Object.hasOwn(policy,'externalAnchorPolicy');
 const externalPolicy=external?JSON.parse(pinnedExternalAnchorConfig(configText)):null;
 const externalKeys=external?[externalPolicy.anchor,...externalPolicy.emergencyKeys]:[];
 const externalPins=externalKeys.map(a=>a.pin);
 const permitLimit=fresh?MAX_FRESH_PERMIT:anchored?MAX_ANCHORED_PERMIT:4096;
 if(policy!==null){
 const schema=dual?(cancellable?(anchored?(fresh?(rotating?'anchorKeys,attestorPem,attestorPin,cancellation,coWriterPem,coWriterPin,freshnessKeys,rotateFreshness,writerPem,writerPin':'anchorKeys,attestorPem,attestorPin,cancellation,coWriterPem,coWriterPin,freshnessKeys,writerPem,writerPin'):'anchorKeys,attestorPem,attestorPin,cancellation,coWriterPem,coWriterPin,writerPem,writerPin'):'attestorPem,attestorPin,cancellation,coWriterPem,coWriterPin,writerPem,writerPin'):'attestorPem,attestorPin,coWriterPem,coWriterPin,writerPem,writerPin'):'attestorPem,attestorPin,writerPem,writerPin';
 const pins=[policy.writerPin,policy.attestorPin,...(dual?[policy.coWriterPin]:[]),...anchorPins,...freshPins,...recoveryWitnessPins,...externalPins];
 if(Object.keys(policy).sort().join(',')!==(fenced?'abandonmentFence,'+schema.replace('freshnessKeys,',external?'externalAnchorPolicy,freshnessKeys,': 'freshnessKeys,').replace('freshnessKeys,',recovery?(witnessed?'freshnessKeys,recoveryGate,recoveryWitnessKeys,':'freshnessKeys,recoveryGate,'):'freshnessKeys,'):schema)||!pins.every(hex)||new Set(pins).size!==pins.length||pins.some(p=>fixed.includes(p)||initialRoster.has(p)))throw Error('WRITER_POLICY');
 writer=publicKey(policy.writerPem,policy.writerPin);publicKey(policy.attestorPem,policy.attestorPin);
 if(dual)coWriter=publicKey(policy.coWriterPem,policy.coWriterPin);
 if(cancellable)cancellationAttestor=publicKey(policy.attestorPem,policy.attestorPin);
 if(anchored){if(!Array.isArray(policy.anchorKeys)||policy.anchorKeys.length!==2||anchorPins[0]>=anchorPins[1])throw Error('ANCHOR_POLICY');for(const a of policy.anchorKeys){if(!a||Object.keys(a).sort().join(',')!=='pem,pin')throw Error('ANCHOR_POLICY');publicKey(a.pem,a.pin);}}
 if(fresh){if(!Array.isArray(policy.freshnessKeys)||policy.freshnessKeys.length!==2||freshPins[0]>=freshPins[1])throw Error('FRESHNESS_POLICY');for(const a of policy.freshnessKeys){if(!a||Object.keys(a).sort().join(',')!=='pem,pin')throw Error('FRESHNESS_POLICY');publicKey(a.pem,a.pin);}}
 if(witnessed){if(!Array.isArray(policy.recoveryWitnessKeys)||policy.recoveryWitnessKeys.length!==2||recoveryWitnessPins[0]>=recoveryWitnessPins[1])throw Error('RECOVERY_WITNESS_POLICY');for(const a of policy.recoveryWitnessKeys){if(!a||Object.keys(a).sort().join(',')!=='pem,pin')throw Error('RECOVERY_WITNESS_POLICY');publicKey(a.pem,a.pin);}}
 if(external){if(externalPolicy.emergencyKeys.some((a,n)=>n>0&&a.pin<=externalPolicy.emergencyKeys[n-1].pin))throw Error('EXTERNAL_POLICY');for(const a of externalKeys){if(!a||Object.keys(a).sort().join(',')!=='pem,pin')throw Error('EXTERNAL_POLICY');publicKey(a.pem,a.pin);}}
 fixed.push(...pins);
 }
 const root=descriptor(c.initialConfig);
 if(initialRoster.has(root.pin)||initialRoster.has(root.commitment))throw Error('ROLE_CONFLICT');
 const identity=hash(JSON.stringify(['PALACO-CITADEL-RECOVERY-GOVERNANCE-IDENTITY-V40',hash(c.initialConfig),...fixed,rosterDigest(initialRoster),THRESHOLD,ROSTER_SIZE,c.custodyRevision,c.custodyHead,c.floorRevision,c.floorHead,c.archiveDigest,c.initialEnvelopeDigest,...(policy===null?[]:(dual?['PALACO-CITADEL-DUAL-WRITER-POLICY-V45',policy.writerPin,policy.coWriterPin,policy.attestorPin,...(cancellable?['PALACO-CITADEL-CANCELLATION-POLICY-V46']:[]),...(anchored?['PALACO-CITADEL-ANCHOR-GATE-POLICY-V48',...anchorPins]:[]),...(fresh?['PALACO-CITADEL-FRESHNESS-GATE-POLICY-V51',...freshPins]:[]),...(rotating?['PALACO-CITADEL-ROTATING-FRESHNESS-POLICY-V52']:[]),...(fenced?['PALACO-CITADEL-ABANDONMENT-FENCE-POLICY-V54']:[]),...(recovery?['PALACO-CITADEL-RECOVERY-GATE-POLICY-V56']:[]),...(witnessed?['PALACO-CITADEL-RECOVERY-WITNESS-GATE-POLICY-V59',...recoveryWitnessPins]:[]),...(external?['PALACO-CITADEL-EXTERNAL-ANCHOR-GATE-POLICY-V64',hash(JSON.stringify(policy.externalAnchorPolicy))]:[])]:['PALACO-CITADEL-WRITER-POLICY-V44',policy.writerPin,policy.attestorPin]))]));
 const genesis=hash(JSON.stringify(['PALACO-CITADEL-RECOVERY-GOVERNANCE-GENESIS-V40',identity]));
 if(!initialize&&!existsSync(path))throw Error('JOURNAL_MISSING');if(initialize&&existsSync(path))throw Error('JOURNAL_EXISTS');
 const db=new DatabaseSync(path,{readOnly});
 function tx(fn,write=false){db.exec(write?'BEGIN IMMEDIATE':'BEGIN');try{const r=fn();db.exec('COMMIT');return r;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 try{
 if(!readOnly)db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
 if(initialize)tx(()=>{db.exec('CREATE TABLE governance_v40_identity(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL); CREATE TABLE governance_v40_records(epoch INTEGER PRIMARY KEY,transition TEXT NOT NULL,receipt TEXT NOT NULL,head TEXT NOT NULL);');db.prepare('INSERT INTO governance_v40_identity VALUES(1,?)').run(identity);if(policy!==null)db.exec('CREATE TABLE governance_v44_permits(epoch INTEGER PRIMARY KEY,permit TEXT NOT NULL)');if(cancellable)db.exec('CREATE TABLE governance_v46_revocations(token TEXT PRIMARY KEY,receipt TEXT NOT NULL)');if(fenced)db.exec('CREATE TABLE governance_v54_abandonments(nonce TEXT PRIMARY KEY,epoch INTEGER NOT NULL,scope TEXT NOT NULL,certificate TEXT NOT NULL,proof TEXT NOT NULL)');},true);
 if(db.prepare('SELECT identity FROM governance_v40_identity WHERE singleton=1').get()?.identity!==identity)throw Error('IDENTITY_CONFLICT');
 }catch(e){db.close();throw e;}
 function proof(desc,text,keyHex,expectedDigest){
 if(typeof text!=='string'||Buffer.byteLength(text)>90*1024*1024||hash(text)!==expectedDigest)throw Error('ENVELOPE_CONFLICT');
 const r=verifyEncryptedArchive(text,desc.text,keyHex,c.custodyRevision,c.custodyHead,c.floorRevision,c.floorHead);
 if(r.state!=='VERIFIED_ENCRYPTED_ARCHIVE_EVIDENCE_ONLY'||r.archiveDigest!==c.archiveDigest)throw Error('ARCHIVE_CONFLICT');
 return r;
 }
 function transition(prior,used,text){
 const r=parse(text);
 if(!r||Object.keys(r).sort().join(',')!=='action,envelopeDigest,nextConfig,nextRoster,reason'||prior.active===null||prior.epoch>=100)throw Error('TRANSITION_CONTEXT');
 let next=null,nextRoster=null;
 if(r.action==='ROTATE'){
 if(r.reason!==null||r.nextRoster!==null||!hex(r.envelopeDigest))throw Error('ROTATION_CONTEXT');
 next=descriptor(r.nextConfig);
 if(used.has(next.pin)||used.has(next.commitment)||next.pin===next.commitment)throw Error('RETIRED_KEY_REUSE');
 }else if(r.action==='REVOKE'){
 if(r.nextConfig!==null||r.nextRoster!==null||r.envelopeDigest!==null||!['COMPROMISE','RETIREMENT','CUSTODY_LOSS'].includes(r.reason))throw Error('REVOCATION_CONTEXT');
 }else if(r.action==='ROSTER'){
 if(r.nextConfig!==null||r.envelopeDigest!==null||r.reason!==null)throw Error('ROSTER_TRANSITION_CONTEXT');
 nextRoster=roster(r.nextRoster);
 if(rosterDigest(nextRoster)===rosterDigest(prior.roster))throw Error('NO_ROSTER_CHANGE');
 for(const pin of nextRoster.keys())if(!prior.roster.has(pin)&&used.has(pin))throw Error('RETIRED_KEY_REUSE');
 }else throw Error('ACTION');
 const epoch=prior.epoch+1,transitionDigest=hash(text);
 const payload=JSON.stringify(['PALACO-CITADEL-RECOVERY-GOVERNANCE-TRANSITION-V40',identity,epoch,prior.head,rosterDigest(prior.roster),prior.active.pin,prior.active.commitment,prior.envelopeDigest,r.action,next?.pin??null,next?.commitment??null,r.envelopeDigest,r.reason,nextRoster?rosterDigest(nextRoster):null,transitionDigest]);
 const currentQuorumPayload=JSON.stringify(['PALACO-CITADEL-CURRENT-GOVERNANCE-QUORUM-V40',payload]);
 const successorQuorumPayload=nextRoster?JSON.stringify(['PALACO-CITADEL-SUCCESSOR-GOVERNANCE-QUORUM-V40',payload]):null;
 return {epoch,previous:prior.head,next,nextRoster,action:r.action,envelopeDigest:r.envelopeDigest,transitionDigest,payload,currentQuorumPayload,successorQuorumPayload};
 }
 function authenticate(prior,i,text){
 const r=parse(text,16384);
 if(!r||Object.keys(r).sort().join(',')!=='currentQuorum,newSignature,oldSignature,successorQuorum')throw Error('RECEIPT_CONTEXT');
 quorum(prior.roster,i.currentQuorumPayload,r.currentQuorum);
 if(i.action==='ROTATE'){sigCheck(prior.active.key,i.payload,r.oldSignature);sigCheck(i.next.key,i.payload,r.newSignature);if(r.successorQuorum!==null)throw Error('UNEXPECTED_QUORUM');}
 else{
 if(r.oldSignature!==null||r.newSignature!==null)throw Error('RECOVERY_SIGNATURES');
 if(i.action==='ROSTER')quorum(i.nextRoster,i.successorQuorumPayload,r.successorQuorum);
 else if(r.successorQuorum!==null)throw Error('UNEXPECTED_QUORUM');
 }
 return hash(JSON.stringify([i.payload,r.currentQuorum,r.successorQuorum,r.oldSignature,r.newSignature]));
 }
 function verifyWriterPermit(i,nextHead,receiptText,writerPermit){
 if(policy!==null){
 const permit=parse(writerPermit,permitLimit);
 if(!permit||Object.keys(permit).sort().join(',')!==(dual?(anchored?(fresh?(recovery?(witnessed?(external?'anchorCertificate,coSignature,custodyHead,custodyIdentity,custodyRevision,externalAnchorHistory,freshnessProof,intentToken,recoveryBundle,recoveryWitnessProof,signature':'anchorCertificate,coSignature,custodyHead,custodyIdentity,custodyRevision,freshnessProof,intentToken,recoveryBundle,recoveryWitnessProof,signature'):'anchorCertificate,coSignature,custodyHead,custodyIdentity,custodyRevision,freshnessProof,intentToken,recoveryBundle,signature'):'anchorCertificate,coSignature,custodyHead,custodyIdentity,custodyRevision,freshnessProof,intentToken,signature'):'anchorCertificate,coSignature,custodyHead,custodyIdentity,custodyRevision,intentToken,signature'):'coSignature,custodyHead,custodyIdentity,custodyRevision,intentToken,signature'):'custodyHead,custodyIdentity,custodyRevision,intentToken,signature')||![permit.custodyHead,permit.custodyIdentity,permit.intentToken].every(hex)||!Number.isSafeInteger(permit.custodyRevision)||permit.custodyRevision<1||permit.custodyRevision>100)throw Error('WRITER_PERMIT');
 const payload=JSON.stringify(['PALACO-CITADEL-EXCLUSIVE-WRITER-PERMIT-V44',identity,policy.writerPin,i.epoch,i.previous,nextHead,i.transitionDigest,hash(receiptText),permit.custodyIdentity,permit.custodyRevision,permit.custodyHead,permit.intentToken]);
 if(dual){
 const joint=JSON.stringify(['PALACO-CITADEL-DUAL-WRITER-PERMIT-V45',policy.coWriterPin,payload]);
 const anchoredPayload=anchored?JSON.stringify(['PALACO-CITADEL-ANCHORED-WRITER-PERMIT-V48',joint,hash(permit.anchorCertificate)]):joint;
 const freshPayload=fresh?JSON.stringify(['PALACO-CITADEL-FRESH-WRITER-PERMIT-V51',anchoredPayload,hash(permit.freshnessProof)]):anchoredPayload;
 const recoveryPayload=recovery?JSON.stringify(['PALACO-CITADEL-RECOVERY-WRITER-PERMIT-V56',freshPayload,hash(permit.recoveryBundle)]):freshPayload;
 const witnessedPayload=witnessed?JSON.stringify(['PALACO-CITADEL-WITNESSED-RECOVERY-WRITER-PERMIT-V59',recoveryPayload,hash(permit.recoveryWitnessProof)]):recoveryPayload;
 const signed=external?JSON.stringify(['PALACO-CITADEL-EXTERNAL-ANCHOR-WRITER-PERMIT-V64',witnessedPayload,hash(permit.externalAnchorHistory)]):witnessedPayload;
 sigCheck(writer,JSON.stringify(['PALACO-CITADEL-PRIMARY-WRITER-V45',signed]),permit.signature);
 sigCheck(coWriter,JSON.stringify(['PALACO-CITADEL-SECONDARY-WRITER-V45',signed]),permit.coSignature);
 }else sigCheck(writer,payload,permit.signature);
 }else if(writerPermit!==null)throw Error('UNEXPECTED_WRITER_PERMIT');
 }

 function verifyCancellation(text){
 if(!cancellable)throw Error('CANCELLATION_POLICY_REQUIRED');
 const r=parse(text,4096);
 if(!r||Object.keys(r).sort().join(',')!=='attestorSignature,coSignature,epoch,governanceHead,governanceIdentity,intentToken,signature'||r.governanceIdentity!==identity||![r.governanceHead,r.intentToken].every(hex)||!Number.isSafeInteger(r.epoch)||r.epoch<0||r.epoch>=100)throw Error('CANCELLATION_CONTEXT');
 const payload=JSON.stringify(['PALACO-CITADEL-PERMIT-CANCELLATION-V46',identity,r.epoch,r.governanceHead,r.intentToken,policy.writerPin,policy.coWriterPin,policy.attestorPin]);
 sigCheck(writer,JSON.stringify(['PALACO-CITADEL-CANCEL-PRIMARY-V46',payload]),r.signature);
 sigCheck(coWriter,JSON.stringify(['PALACO-CITADEL-CANCEL-SECONDARY-V46',payload]),r.coSignature);
 sigCheck(cancellationAttestor,JSON.stringify(['PALACO-CITADEL-CANCEL-ATTESTOR-V46',payload]),r.attestorSignature);
 return r;
 }
 function scanRevocations(){
 const result=new Map();if(!cancellable)return result;
 for(const row of db.prepare('SELECT token,receipt FROM governance_v46_revocations ORDER BY token LIMIT 101').iterate()){
 if(result.size>=100)throw Error('REVOCATION_LIMIT');
 const r=verifyCancellation(row.receipt);if(row.token!==r.intentToken||result.has(row.token))throw Error('REVOCATION_CONFLICT');
 result.set(row.token,{...r,receiptText:row.receipt});
 }return result;
 }
 function revocationSet(revoked){return [...revoked.values()].map(r=>({token:r.intentToken,receiptText:r.receiptText}));}
 function anchorCheck(certificateText,prior,entries,used,revoked,previousAnchor,live,reserved=freshPins){
 const cert=readPortableRevocationAnchor(certificateText,policy.anchorKeys),m=cert.manifest;
 const e=entries.map(e=>({...e,permitDigest:hash(db.prepare('SELECT permit FROM governance_v44_permits WHERE epoch=?').get(e.epoch).permit)}));
 if(m.governanceIdentity!==identity||m.governanceGenesis!==genesis||m.epoch!==prior.epoch||m.governanceHead!==prior.head||m.intentSequence!==prior.epoch||JSON.stringify(m.entries)!==JSON.stringify(e)||JSON.stringify(m.usedPins)!==JSON.stringify([...used].filter(p=>!anchorPins.includes(p)&&!reserved.includes(p)).sort()))throw Error('ANCHOR_SOURCE_CONTEXT');
 const current=revocationSet(revoked);
 if(live?JSON.stringify(current)!==JSON.stringify(m.revocations):!m.revocations.every(v=>current.some(w=>JSON.stringify(v)===JSON.stringify(w))))throw Error('ANCHOR_REVOCATION_CONFLICT');
 if(previousAnchor&&(cert.identity!==previousAnchor.identity||cert.revision<=previousAnchor.revision||!previousAnchor.manifest.revocations.every(v=>m.revocations.some(w=>JSON.stringify(v)===JSON.stringify(w)))))throw Error('ANCHOR_CONTINUITY');
 return cert;
 }
 function permitAnchor(permitText,prior,entries,used,revoked,previousAnchor,live,reserved=freshPins){
 const permit=parse(permitText,permitLimit),cert=anchorCheck(permit.anchorCertificate,prior,entries,used,revoked,previousAnchor,live,reserved),m=cert.manifest;
 if(m.custodyIdentity!==permit.custodyIdentity||m.custodyRevision!==permit.custodyRevision||m.custodyHead!==permit.custodyHead)throw Error('ANCHOR_CUSTODY_CONFLICT');
 return cert;
 }
 function verifyFreshPermit(text,i,head,receiptText,previousAnchor,nonces,previousFreshness=null){
 const p=parse(text,permitLimit),scope=executionFreshnessScope(identity,i.epoch,i.previous,head,i.transitionDigest,hash(receiptText),p.intentToken,p.anchorCertificate);
 const v=readExecutionFreshness(p.freshnessProof,policy,identity,p.anchorCertificate,scope,previousAnchor,previousFreshness);
 const pins=[...v.activePins,...v.retiredPins];
 if(i.nextRoster&&[...i.nextRoster.keys()].some(p=>pins.includes(p))||i.next&&(pins.includes(i.next.pin)||pins.includes(i.next.commitment)))throw Error('FRESHNESS_ROLE_CONFLICT');
 if(nonces.has(v.nonce))throw Error('FRESHNESS_REPLAY');
 nonces.add(v.nonce);
 return v;
 }
 function abandonmentAt(row,snapshot,entries,revoked){
 if(!hex(row.scope)||!Number.isSafeInteger(row.epoch)||row.epoch!==snapshot.prior.epoch)throw Error('ABANDONMENT_SCOPE');
 const cert=anchorCheck(row.certificate,snapshot.prior,entries.slice(0,row.epoch),snapshot.used,revoked,snapshot.lastAnchor,false,snapshot.reserved);
 const v=readAbandonedFreshness(row.proof,policy,identity,row.certificate,row.scope,snapshot.lastAnchor,snapshot.lastFreshness);
 if(v.anchor.head!==cert.head||v.rosterEpoch!==(snapshot.lastFreshness?.rosterEpoch??0))throw Error('ABANDONMENT_ROSTER');
 return v;
 }
 function abandonmentDigest(records){return hash(JSON.stringify(['PALACO-CITADEL-SOURCE-ABANDONMENTS-V54',identity,records]));}
 function recoveryCheck(bundleText,prior,entries,previous){
 const bundle=parse(bundleText,2*1024*1024),last=bundle?.records?.at(-1);
 if(!last)throw Error('RECOVERY_REQUIRED');
 const v=verifyPortableRecoveryCustody(configText,bundleText,last.revision,last.head),m=v.manifest;
 if(v.state!=='VERIFIED_PORTABLE_RECOVERY_CUSTODY_EVIDENCE_ONLY'||m.governanceIdentity!==identity||m.genesis!==genesis||m.epoch!==prior.epoch||m.governanceHead!==prior.head)throw Error('RECOVERY_CONTEXT');
 const history=entries.map(e=>({epoch:e.epoch,head:e.head,permitDigest:hash(db.prepare('SELECT permit FROM governance_v44_permits WHERE epoch=?').get(e.epoch).permit),previous:e.previous}));
 if(JSON.stringify(history)!==JSON.stringify(m.history))throw Error('RECOVERY_HISTORY');
 if(previous&&(v.identity!==previous.identity||v.revision<=previous.revision||bundle.records[previous.revision-1]?.head!==previous.head))throw Error('RECOVERY_ANCESTRY');
 return v;
 }
 function checkRecoveryFence(v,abandoned){
 const entries=[...abandoned.values()].filter(e=>e.epoch<=v.manifest.epoch);
 if(JSON.stringify(entries)!==JSON.stringify(v.manifest.entries))throw Error('RECOVERY_FENCE_CONFLICT');
 }
 function verifyRecoveryWitness(p,i,nextHead,receiptText,previousRecovery,previousWitness,used,freshness,nonces){
 const scope=executionFreshnessScope(identity,i.epoch,i.previous,nextHead,i.transitionDigest,hash(receiptText),p.intentToken,p.anchorCertificate);
 const v=readRecoveryExecutionWitness(configText,p.recoveryWitnessProof,p.recoveryBundle,scope,p.freshnessProof,previousRecovery,previousWitness);
 const old=new Set(previousWitness?[...previousWitness.activePins,...previousWitness.retiredPins]:recoveryWitnessPins);
 const pins=[...v.activePins,...v.retiredPins],blocked=new Set([...freshness.activePins,...freshness.retiredPins,...freshness.anchor.manifest.witnessPins]);
 if(pins.some(pin=>blocked.has(pin)||used.has(pin)&&!old.has(pin))||i.nextRoster&&[...i.nextRoster.keys()].some(pin=>pins.includes(pin))||i.next&&(pins.includes(i.next.pin)||pins.includes(i.next.commitment))||nonces.has(v.nonce))throw Error('RECOVERY_WITNESS_ROLE_OR_REPLAY');
 nonces.add(v.nonce);
 return v;
 }
 function externalCheck(p,prior,previous,used,i=null,freshness=null,witness=null){
 const v=readExternalAnchorGate(configText,p.externalAnchorHistory,p.recoveryBundle,p.recoveryWitnessProof,identity,prior.epoch,prior.head,previous);
 const pins=[...v.anchorPins,...v.tribunalPins],old=new Set(previous?[...previous.anchorPins,...previous.tribunalPins]:externalPins);
 const blocked=new Set([...(freshness?[...freshness.activePins,...freshness.retiredPins,...freshness.anchor.manifest.witnessPins]:[]),...(witness?[...witness.activePins,...witness.retiredPins]:[])]);
 if(new Set(pins).size!==pins.length||pins.some(pin=>blocked.has(pin)||used.has(pin)&&!old.has(pin))||i?.nextRoster&&[...i.nextRoster.keys()].some(pin=>pins.includes(pin))||i?.next&&(pins.includes(i.next.pin)||pins.includes(i.next.commitment)))throw Error('EXTERNAL_ROLE_CONFLICT');
 return v;
 }
 function scan(){
 const ids=db.prepare('SELECT * FROM governance_v40_identity LIMIT 2').all();if(ids.length!==1||ids[0].singleton!==1||ids[0].identity!==identity)throw Error('IDENTITY_CONFLICT');
 const revoked=scanRevocations(),ancestry=[genesis];let lastAnchor=null,lastFreshness=null;const freshNonces=new Set();
 const reserved=()=>lastFreshness?[...lastFreshness.activePins,...lastFreshness.retiredPins]:freshPins;
 const snapshots=[],recoveryClaims=[];let lastRecovery=null,lastRecoveryWitness=null,lastExternal=null;const recoveryWitnessNonces=new Set();
 let prior={epoch:0,head:genesis,active:root,roster:initialRoster,envelopeDigest:c.initialEnvelopeDigest},bytes=0;const used=new Set([...fixed,...initialRoster.keys(),root.pin,root.commitment]),retired=[],retiredGovernors=[],entries=[];
 const snapshot=()=>({prior,used:new Set(used),lastAnchor,lastFreshness,reserved:reserved()});
 for(const r of db.prepare('SELECT * FROM governance_v40_records ORDER BY epoch').iterate()){
 if(fenced)snapshots.push(snapshot());
 if((bytes+=Buffer.byteLength(r.transition)+Buffer.byteLength(r.receipt))>16*1024*1024)throw Error('LEDGER_LIMIT');
 const i=transition(prior,used,r.transition),head=authenticate(prior,i,r.receipt);
 if(r.epoch!==i.epoch||r.head!==head)throw Error('LEDGER_CONFLICT');
 if(policy!==null){const permit=db.prepare('SELECT permit FROM governance_v44_permits WHERE epoch=?').get(r.epoch);verifyWriterPermit(i,head,r.receipt,permit?.permit);if(cancellable&&revoked.has(parse(permit.permit,permitLimit).intentToken))throw Error('REVOKED_PERMIT_IN_HISTORY');const v=fresh?verifyFreshPermit(permit.permit,i,head,r.receipt,lastAnchor,freshNonces,lastFreshness):null;if(anchored)lastAnchor=permitAnchor(permit.permit,prior,entries,used,revoked,lastAnchor,false,reserved());if(v){lastFreshness=v;for(const pin of reserved())used.add(pin);}if(recovery){const p=parse(permit.permit,permitLimit),previous=lastRecovery;lastRecovery=recoveryCheck(p.recoveryBundle,prior,entries,lastRecovery);recoveryClaims.push(lastRecovery);if(witnessed){lastRecoveryWitness=verifyRecoveryWitness(p,i,head,r.receipt,previous,lastRecoveryWitness,used,v,recoveryWitnessNonces);for(const pin of [...lastRecoveryWitness.activePins,...lastRecoveryWitness.retiredPins])used.add(pin);if(external){lastExternal=externalCheck(p,prior,lastExternal,used,i,v,lastRecoveryWitness);for(const pin of [...lastExternal.anchorPins,...lastExternal.tribunalPins])used.add(pin);}}}bytes+=Buffer.byteLength(permit.permit);if(bytes>16*1024*1024)throw Error('LEDGER_LIMIT');}
 ancestry.push(head);
 entries.push({epoch:i.epoch,previous:i.previous,head,decisionDigest:hash(JSON.stringify(JSON.parse(i.payload).slice(0,-1))),transitionDigest:i.transitionDigest,currentSigners:parse(r.receipt,16384).currentQuorum.map(x=>x.pin),action:i.action});
 if(i.action==='ROSTER'){
 for(const pin of prior.roster.keys())if(!i.nextRoster.has(pin))retiredGovernors.push(pin);
 for(const pin of i.nextRoster.keys())used.add(pin);
 prior={...prior,epoch:i.epoch,head,roster:i.nextRoster};
 }else{
 retired.push(prior.active.pin,prior.active.commitment);
 if(i.next){used.add(i.next.pin);used.add(i.next.commitment);}
 prior={...prior,epoch:i.epoch,head,active:i.next,envelopeDigest:i.envelopeDigest};
 }
 }
 if(policy!==null&&db.prepare('SELECT count(*) AS n FROM governance_v44_permits').get().n!==prior.epoch)throw Error('PERMIT_CARDINALITY');
 for(const r of revoked.values())if(ancestry[r.epoch]!==r.governanceHead)throw Error('REVOCATION_ANCESTRY');
 const abandoned=new Map();let abandonmentBytes=0;
 if(fenced){
 snapshots.push(snapshot());
 for(const row of db.prepare('SELECT * FROM governance_v54_abandonments ORDER BY nonce LIMIT 101').iterate()){
 if(abandoned.size>=100||(abandonmentBytes+=Buffer.byteLength(row.certificate)+Buffer.byteLength(row.proof))>16*1024*1024||!snapshots[row.epoch])throw Error('ABANDONMENT_LIMIT');
 const v=abandonmentAt(row,snapshots[row.epoch],entries,revoked);
 if(v.nonce!==row.nonce||freshNonces.has(v.nonce)||abandoned.has(v.nonce))throw Error('ABANDONMENT_CONFLICT');
 abandoned.set(v.nonce,{nonce:v.nonce,epoch:row.epoch,scope:row.scope,proofDigest:v.proofDigest,certificateDigest:hash(row.certificate),reason:v.reason});
 }
 }
 for(const claim of recoveryClaims)checkRecoveryFence(claim,abandoned);
 return {prior,used,retired,retiredGovernors,bytes,entries,revoked,lastAnchor,freshNonces,lastFreshness,freshReserved:reserved(),abandoned,abandonmentBytes,lastRecovery,lastRecoveryWitness,recoveryWitnessNonces,lastExternal};
 }
 function current(epoch,head){const s=scan();if(s.prior.epoch!==epoch||s.prior.head!==head)throw Error('EXTERNAL_FLOOR');return s;}
 function describe(i){return {epoch:i.epoch,previous:i.previous,action:i.action,transitionDigest:i.transitionDigest,receiptPayload:i.payload,currentQuorumPayload:i.currentQuorumPayload,successorQuorumPayload:i.successorQuorumPayload,nextRosterPins:i.nextRoster?[...i.nextRoster.keys()]:null,nextRecoveryPin:i.next?.pin??null,envelopeDigest:i.envelopeDigest,identity,authorization:'DENY'};}
 function prepare(epoch,head,transitionText){try{gate();return tx(()=>{const s=current(epoch,head),i=transition(s.prior,s.used,transitionText);return {state:'PREPARED_RECOVERY_GOVERNANCE_EVIDENCE_ONLY',...describe(i)};});}catch{return deny('PREPARE_FAILURE');}}
 function commit(epoch,head,transitionText,receiptText,envelopeText=null,keyHex=null,writerPermit=null){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(epoch,head),i=transition(s.prior,s.used,transitionText),nextHead=authenticate(s.prior,i,receiptText);
 verifyWriterPermit(i,nextHead,receiptText,writerPermit);
 if(cancellable&&s.revoked.has(parse(writerPermit,permitLimit).intentToken))throw Error('PERMIT_REVOKED');
 if(anchored)permitAnchor(writerPermit,s.prior,s.entries,s.used,s.revoked,s.lastAnchor,true,s.freshReserved);
 const freshResult=fresh?verifyFreshPermit(writerPermit,i,nextHead,receiptText,s.lastAnchor,s.freshNonces,s.lastFreshness):null;
 if(freshResult&&s.abandoned.has(freshResult.nonce))throw Error('ABANDONED_CHALLENGE');
 if(recovery){const p=parse(writerPermit,permitLimit);checkRecoveryFence(recoveryCheck(p.recoveryBundle,s.prior,s.entries,s.lastRecovery),s.abandoned);if(witnessed){const w=verifyRecoveryWitness(p,i,nextHead,receiptText,s.lastRecovery,s.lastRecoveryWitness,s.used,freshResult,s.recoveryWitnessNonces);if(external)externalCheck(p,s.prior,s.lastExternal,s.used,i,freshResult,w);}}
 if(i.next)proof(i.next,envelopeText,keyHex,i.envelopeDigest);else if(envelopeText!==null||keyHex!==null)throw Error('REVOCATION_INPUT');
 if(s.bytes+Buffer.byteLength(transitionText)+Buffer.byteLength(receiptText)+(writerPermit===null?0:Buffer.byteLength(writerPermit))>16*1024*1024)throw Error('LEDGER_LIMIT');
 db.prepare('INSERT INTO governance_v40_records VALUES(?,?,?,?)').run(i.epoch,transitionText,receiptText,nextHead);
 if(policy!==null)db.prepare('INSERT INTO governance_v44_permits VALUES(?,?)').run(i.epoch,writerPermit);
 return {state:i.action==='ROSTER'?'COMMITTED_GOVERNANCE_ROSTER_EVIDENCE_ONLY':i.next?'COMMITTED_KEY_ROTATION_EVIDENCE_ONLY':'COMMITTED_TERMINAL_REVOCATION_EVIDENCE_ONLY',...describe(i),head:nextHead};
 },true);}catch{return deny('COMMIT_FAILURE');}}
 function inspect(epoch,head){try{gate();return tx(()=>{const {prior,retired,retiredGovernors}=current(epoch,head);return {state:'VERIFIED_RECOVERY_GOVERNANCE_EVIDENCE_ONLY',epoch:prior.epoch,head:prior.head,activeRecoveryPin:prior.active?.pin??null,activeEncryptionCommitment:prior.active?.commitment??null,envelopeDigest:prior.envelopeDigest,retired,retiredGovernors,rosterPins:[...prior.roster.keys()],threshold:THRESHOLD,identity,authorization:'DENY'};});}catch{return deny('INSPECT_FAILURE');}}
 function verifyRecovery(epoch,head,envelopeText,keyHex){try{gate();return tx(()=>{
 const {prior}=current(epoch,head);if(!prior.active)return deny('RECOVERY_REVOKED');
 const r=proof(prior.active,envelopeText,keyHex,prior.envelopeDigest);
 return {...r,state:'VERIFIED_GOVERNED_RECOVERY_EVIDENCE_ONLY',epoch:prior.epoch,governanceHead:prior.head,governanceIdentity:identity,authorization:'DENY'};
 });}catch{return deny('RECOVERY_FAILURE');}}
 function exportVerifiedHistory(epoch,head){try{gate();return tx(()=>{
 const s=current(epoch,head);
 return {state:'VERIFIED_GOVERNANCE_SIGNATURE_HISTORY_EVIDENCE_ONLY',identity,genesis,epoch,head,entries:s.entries,usedPins:[...s.used].sort(),authorization:'DENY'};
 });}catch{return deny('HISTORY_EXPORT_FAILURE');}}
 function previewSignedTransition(epoch,head,transitionText,receiptText){try{gate();return tx(()=>{
 const s=current(epoch,head),i=transition(s.prior,s.used,transitionText),expectedHead=authenticate(s.prior,i,receiptText);
 return {state:'VERIFIED_SIGNED_TRANSITION_EVIDENCE_ONLY',...describe(i),expectedHead,receiptDigest:hash(receiptText),authorization:'DENY'};
 });}catch{return deny('TRANSITION_PREVIEW_FAILURE');}}
 function recoverWriterPermit(epoch,head){try{gate();return tx(()=>{
 const s=current(epoch,head);
 if(policy===null||epoch<1)return deny('WRITER_POLICY_REQUIRED');
 const permit=db.prepare('SELECT permit FROM governance_v44_permits WHERE epoch=?').get(epoch).permit;
 return {state:'VERIFIED_WRITER_PERMIT_EVIDENCE_ONLY',epoch,head,identity,permitText:permit,permitDigest:hash(permit),authorization:'DENY'};
 });}catch{return deny('PERMIT_RECOVERY_FAILURE');}}
 function revokePermit(epoch,head,receiptText){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(epoch,head),r=verifyCancellation(receiptText),existing=s.revoked.get(r.intentToken);
 if(existing){if(existing.receiptText!==receiptText)throw Error('REVOCATION_CONFLICT');}
 else{
 if(r.epoch!==epoch||r.governanceHead!==head||s.revoked.size>=100)throw Error('REVOCATION_FLOOR');
 db.prepare('INSERT INTO governance_v46_revocations VALUES(?,?)').run(r.intentToken,receiptText);
 }
 return {state:'COMMITTED_PERMIT_REVOCATION_EVIDENCE_ONLY',intentToken:r.intentToken,receiptDigest:hash(receiptText),identity,authorization:'DENY'};
 },true);}catch{return deny('REVOCATION_FAILURE');}}
 function recoverPermitRevocation(epoch,head,token){try{gate();return tx(()=>{
 const s=current(epoch,head),r=s.revoked.get(token);if(!r)throw Error('REVOCATION_MISSING');
 return {state:'VERIFIED_PERMIT_REVOCATION_EVIDENCE_ONLY',intentToken:token,receiptText:r.receiptText,receiptDigest:hash(r.receiptText),identity,authorization:'DENY'};
 });}catch{return deny('REVOCATION_RECOVERY_FAILURE');}}
 function exportRevocationHistory(epoch,head){try{gate();return tx(()=>{
 const s=current(epoch,head);if(!cancellable)throw Error('CANCELLATION_POLICY_REQUIRED');
 const entries=s.entries.map(e=>({...e,permitDigest:hash(db.prepare('SELECT permit FROM governance_v44_permits WHERE epoch=?').get(e.epoch).permit)}));
 const revocations=[...s.revoked.values()].map(r=>({token:r.intentToken,receiptText:r.receiptText}));
 const revocationDigest=hash(JSON.stringify(['PALACO-CITADEL-REVOCATION-SET-V47',identity,revocations]));
 return {state:'VERIFIED_REVOCATION_HISTORY_EVIDENCE_ONLY',identity,genesis,epoch,head,entries,revocations,revocationDigest,usedPins:[...s.used].filter(p=>!anchorPins.includes(p)&&!s.freshReserved.includes(p)).sort(),authorization:'DENY'};
 });}catch{return deny('REVOCATION_EXPORT_FAILURE');}}
 function verifyAnchorForWrite(epoch,head,certificateText){try{gate();return tx(()=>{
 const s=current(epoch,head);if(!anchored)throw Error('ANCHOR_POLICY_REQUIRED');
 const cert=anchorCheck(certificateText,s.prior,s.entries,s.used,s.revoked,s.lastAnchor,true,s.freshReserved);
 return {state:'VERIFIED_SOURCE_ANCHOR_EVIDENCE_ONLY',...cert,authorization:'DENY'};
 });}catch{return deny('ANCHOR_VERIFICATION_FAILURE');}}
 function inspectFreshnessFloor(epoch,head){try{gate();return tx(()=>{
 const s=current(epoch,head);if(!fresh)throw Error('FRESHNESS_POLICY_REQUIRED');
 const v=s.lastFreshness;return {state:'VERIFIED_SOURCE_FRESHNESS_FLOOR_EVIDENCE_ONLY',epoch,head,identity,rosterEpoch:v?.rosterEpoch??0,rosterHead:v?.rosterHead??null,activePins:v?.activePins??freshPins,retiredPins:v?.retiredPins??[],authorization:'DENY'};
 });}catch{return deny('FRESHNESS_FLOOR_FAILURE');}}
 function registerAbandonedFreshness(epoch,head,certificate,scope,proofText){if(readOnly)return deny('READ_ONLY_MODE');try{gate();return tx(()=>{
 const s=current(epoch,head);if(!fenced)throw Error('ABANDONMENT_POLICY_REQUIRED');
 const row={epoch,scope,certificate,proof:proofText};
 const v=abandonmentAt(row,{prior:s.prior,used:s.used,lastAnchor:s.lastAnchor,lastFreshness:s.lastFreshness,reserved:s.freshReserved},s.entries,s.revoked);
 anchorCheck(certificate,s.prior,s.entries,s.used,s.revoked,s.lastAnchor,true,s.freshReserved);
 if(s.freshNonces.has(v.nonce))throw Error('ALREADY_EXECUTED');
 const existing=s.abandoned.get(v.nonce);
 const entry={nonce:v.nonce,epoch,scope,proofDigest:v.proofDigest,certificateDigest:hash(certificate),reason:v.reason};
 if(existing){if(JSON.stringify(existing)!==JSON.stringify(entry))throw Error('ABANDONMENT_CONFLICT');}
 else{
 if(s.abandoned.size>=100||s.abandonmentBytes+Buffer.byteLength(certificate)+Buffer.byteLength(proofText)>16*1024*1024)throw Error('ABANDONMENT_LIMIT');
 db.prepare('INSERT INTO governance_v54_abandonments VALUES(?,?,?,?,?)').run(v.nonce,epoch,scope,certificate,proofText);
 }
 const entries=[...new Map([...s.abandoned,[v.nonce,entry]]).values()].sort((a,b)=>a.nonce<b.nonce?-1:a.nonce>b.nonce?1:0);
 return {state:'COMMITTED_SOURCE_ABANDONMENT_EVIDENCE_ONLY',identity,epoch,head,nonce:v.nonce,digest:abandonmentDigest(entries),authorization:'DENY'};
 },true);}catch{return deny('ABANDONMENT_REGISTRATION_FAILURE');}}
 function exportAbandonmentFence(epoch,head){try{gate();return tx(()=>{
 const s=current(epoch,head);if(!fenced)throw Error('ABANDONMENT_POLICY_REQUIRED');
 const entries=[...s.abandoned.values()];
 return {state:'VERIFIED_SOURCE_ABANDONMENT_FENCE_EVIDENCE_ONLY',identity,epoch,head,entries,digest:abandonmentDigest(entries),authorization:'DENY'};
 });}catch{return deny('ABANDONMENT_EXPORT_FAILURE');}}
 function verifyRecoveryForWrite(epoch,head,bundleText){try{gate();return tx(()=>{
 const s=current(epoch,head);if(!recovery)throw Error('RECOVERY_POLICY_REQUIRED');
 const v=recoveryCheck(bundleText,s.prior,s.entries,s.lastRecovery);checkRecoveryFence(v,s.abandoned);
 return {state:'VERIFIED_SOURCE_RECOVERY_PREFLIGHT_EVIDENCE_ONLY',revision:v.revision,head:v.head,identity:v.identity,bundleDigest:v.bundleDigest,authorization:'DENY'};
 });}catch{return deny('RECOVERY_PREFLIGHT_FAILURE');}}
 function inspectRecoveryWitnessFloor(epoch,head){try{gate();return tx(()=>{
 const s=current(epoch,head);if(!witnessed)throw Error('RECOVERY_WITNESS_POLICY_REQUIRED');
 const v=s.lastRecoveryWitness;return {state:'VERIFIED_SOURCE_RECOVERY_WITNESS_FLOOR_EVIDENCE_ONLY',identity,epoch,head,revision:v?.revision??0,recoveryHead:v?.head??null,rosterEpoch:v?.rosterEpoch??0,rosterHead:v?.rosterHead??null,activePins:v?.activePins??recoveryWitnessPins,retiredPins:v?.retiredPins??[],authorization:'DENY'};
 });}catch{return deny('RECOVERY_WITNESS_FLOOR_FAILURE');}}
 function verifyExternalAnchorForWrite(epoch,head,historyText,bundleText,witnessProof){try{gate();return tx(()=>{
 const s=current(epoch,head);if(!external)throw Error('EXTERNAL_POLICY_REQUIRED');
 const v=externalCheck({externalAnchorHistory:historyText,recoveryBundle:bundleText,recoveryWitnessProof:witnessProof},s.prior,s.lastExternal,s.used);
 return {state:'VERIFIED_SOURCE_EXTERNAL_ANCHOR_PREFLIGHT_EVIDENCE_ONLY',identity:v.identity,sequence:v.sequence,head:v.head,historyDigest:v.historyDigest,authorization:'DENY'};
 });}catch{return deny('EXTERNAL_PREFLIGHT_FAILURE');}}
 function inspectExternalAnchorFloor(epoch,head){try{gate();return tx(()=>{
 const s=current(epoch,head);if(!external)throw Error('EXTERNAL_POLICY_REQUIRED');
 const v=s.lastExternal;return {state:'VERIFIED_SOURCE_EXTERNAL_ANCHOR_FLOOR_EVIDENCE_ONLY',identity,epoch,head,sequence:v?.sequence??0,anchorHead:v?.head??null,anchorEpoch:v?.anchorEpoch??0,tribunalEpoch:v?.tribunalEpoch??0,anchorPins:v?.anchorPins??externalPins.slice(0,1),tribunalPins:v?.tribunalPins??externalPins.slice(1),authorization:'DENY'};
 });}catch{return deny('EXTERNAL_FLOOR_FAILURE');}}
 return Object.freeze({identity,genesis,prepare,commit,inspect,verifyRecovery,exportVerifiedHistory,previewSignedTransition,recoverWriterPermit,revokePermit,recoverPermitRevocation,exportRevocationHistory,verifyAnchorForWrite,inspectFreshnessFloor,registerAbandonedFreshness,exportAbandonmentFence,verifyRecoveryForWrite,inspectRecoveryWitnessFloor,verifyExternalAnchorForWrite,inspectExternalAnchorFloor,close:()=>db.close()});
}
