// CI-only empty-genesis paired-root CAS. No production authorization.
import {DatabaseSync} from 'node:sqlite';
import {createHash,createPublicKey} from 'node:crypto';
import {pairedRoot,inspectDualIndex} from './registry-pin-dual-index-issuance-ci.mjs';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
function empty(domain,version){let r=hash(['PALACO-CITADEL-'+domain+'-EMPTY-'+version]);for(let i=0;i<256;i++)r=hash(['PALACO-CITADEL-'+domain+'-NODE-'+version,r,r]);return r;}
export function emptyGenesis(journalId,issuerPin){
 const recordRoot=empty('SPARSE','V7'),indexRoot=empty('UNIQUE','V8');
 return {recordRoot,indexRoot,pair:pairedRoot(journalId,issuerPin,recordRoot,indexRoot)};
}
export function openRootCas(path,configText){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')throw Error('CI_ONLY');
 if(typeof path!=='string'||!path||path===':memory:')throw Error('DURABLE_PATH_REQUIRED');
 if(typeof configText!=='string'||Buffer.byteLength(configText)>65536)throw Error('INVALID_CONFIG');
 const {journalId,issuerPin,issuerPem,expectedGenesis}=JSON.parse(configText);
 const key=createPublicKey(issuerPem);
 if(!hex(journalId)||!hex(issuerPin)||key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails?.namedCurve!=='prime256v1'||createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex')!==issuerPin)throw Error('IDENTITY_CONFLICT');
 const genesis=emptyGenesis(journalId,issuerPin);
 if(expectedGenesis!==genesis.pair)throw Error('GENESIS_CONFLICT');
 const db=new DatabaseSync(path);
 function tx(fn){db.exec('BEGIN IMMEDIATE');try{const result=fn();db.exec('COMMIT');return result;}catch(e){try{db.exec('ROLLBACK');}catch{}throw e;}}
 function read(){return db.prepare('SELECT * FROM issuance_v9_root WHERE singleton=1').get();}
 function valid(r){return r&&r.journal_id===journalId&&r.issuer_pin===issuerPin&&r.genesis===genesis.pair&&Number.isSafeInteger(r.revision)&&r.revision>=0&&pairedRoot(journalId,issuerPin,r.record_root,r.index_root)===r.pair&&(r.revision!==0||r.pair===genesis.pair);}
 try{
 db.exec('PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;');
 tx(()=>{
 db.exec('CREATE TABLE IF NOT EXISTS issuance_v9_root(singleton INTEGER PRIMARY KEY CHECK(singleton=1),journal_id TEXT NOT NULL,issuer_pin TEXT NOT NULL,genesis TEXT NOT NULL,revision INTEGER NOT NULL CHECK(revision>=0),record_root TEXT NOT NULL,index_root TEXT NOT NULL,pair TEXT NOT NULL);');
 const r=read();
 if(!r)db.prepare('INSERT INTO issuance_v9_root VALUES(1,?,?,?,0,?,?,?)').run(journalId,issuerPin,genesis.pair,genesis.recordRoot,genesis.indexRoot,genesis.pair);
 else if(!valid(r))throw Error('PERSISTED_ROOT_CONFLICT');
 });
 }catch(e){db.close();throw e;}
 function inspect(){try{return tx(()=>{const r=read();return valid(r)?{...r,authorization:'DENY'}:deny('PERSISTED_ROOT_CONFLICT');});}catch{return deny('STORAGE_FAILURE');}}
 function advance(requestText,proofText){
 if(typeof requestText!=='string'||Buffer.byteLength(requestText)>65536)return deny('INVALID_REQUEST');
 try{
 const req=JSON.parse(requestText);
 return tx(()=>{
 const r=read();
 if(!valid(r))return deny('PERSISTED_ROOT_CONFLICT');
 if(req.expectedRevision!==r.revision||req.previousPair!==r.pair)return deny('STALE_PREDECESSOR');
 if(r.revision>=Number.MAX_SAFE_INTEGER)return deny('REVISION_EXHAUSTED');
 const c={journalId,issuerPin,issuerPem,previousRecordRoot:r.record_root,previousIndexRoot:r.index_root,previousPair:r.pair,expectedRecordRoot:req.recordRoot,expectedIndexRoot:req.indexRoot,expectedPair:req.pair};
 const result=inspectDualIndex(JSON.stringify(c),proofText);
 if(result.state!=='VERIFIED_EVIDENCE_ONLY')return deny('PROOF_'+result.reason);
 const updated=db.prepare('UPDATE issuance_v9_root SET revision=?,record_root=?,index_root=?,pair=? WHERE singleton=1 AND revision=? AND pair=?').run(r.revision+1,req.recordRoot,req.indexRoot,req.pair,r.revision,r.pair);
 if(updated.changes!==1)throw Error('CAS_CONFLICT');
 return {state:'COMMITTED_EVIDENCE_ONLY',revision:r.revision+1,pair:req.pair,authorization:'DENY'};
 });
 }catch{return deny('STORAGE_OR_REQUEST_FAILURE');}
 }
 return Object.freeze({inspect,advance,close:()=>db.close()});
}
