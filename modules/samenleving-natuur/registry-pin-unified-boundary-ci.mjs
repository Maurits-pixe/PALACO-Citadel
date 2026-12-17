// CI-only unified read-only review; no issuance capability.
import {createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {inspectIncidentEnforcement} from './registry-pin-incident-enforcement-ci.mjs';
import {openStatusLedger} from './registry-pin-monotonic-status-ledger-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const deny=reason=>({state:'DENY',reason,authorization:'DENY'});
export function inspectUnifiedBoundary(incidentPath,statusPath,trustText,statusText,expectedEpoch,expectedHead){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1')return deny('CI_ONLY');
 let ledger,db;
 try{
 if(typeof trustText!=='string'||Buffer.byteLength(trustText)>262144||!Number.isSafeInteger(expectedEpoch)||expectedEpoch<1)return deny('INVALID_EXPECTATION');
 // Refuse to initialize missing ledger storage during review.
 db=new DatabaseSync(statusPath,{readOnly:true});
 const n=db.prepare('SELECT count(*) AS n FROM issuance_v20_identity').get().n;
 db.close();db=undefined;
 if(n!==1)return deny('STATUS_IDENTITY_CONFLICT');
 ledger=openStatusLedger(statusPath,trustText);
 const first=ledger.inspect(expectedEpoch,expectedHead);
 if(first.state!=='VERIFIED_CLEAR_EVIDENCE_ONLY')return deny('STATUS_'+first.state);
 const local=inspectIncidentEnforcement(incidentPath,trustText,statusText,null);
 if(local.state!=='VERIFIED_CLEAR_EVIDENCE_ONLY'||local.epoch!==first.epoch)return deny('INCIDENT_STATUS_CONFLICT');
 const last=ledger.inspect(expectedEpoch,expectedHead);
 if(last.state!=='VERIFIED_CLEAR_EVIDENCE_ONLY')return deny('STATUS_CHANGED');
 const digest=hash(JSON.stringify(['PALACO-CITADEL-UNIFIED-REVIEW-V21',ledger.identity,first.epoch,first.head,local.statusDigest]));
 return {state:'VERIFIED_REVIEW_ONLY',digest,epoch:first.epoch,authorization:'DENY'};
 }catch{return deny('BOUNDARY_FAILURE');}finally{if(db)db.close();if(ledger)ledger.close();}
}
