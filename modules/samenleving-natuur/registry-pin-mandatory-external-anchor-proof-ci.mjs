// v64 portable external anchor gate; evidence only.
import {createHash} from 'node:crypto';
import {verifyExternalRecoveryAnchorHistory} from './registry-pin-external-recovery-anchor-ledger-ci.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export function pinnedExternalAnchorConfig(configText){
 const c=JSON.parse(configText),p=c.writerPolicy?.externalAnchorPolicy;
 if(!p||Object.keys(p).sort().join(',')!=='anchor,emergencyKeys,rotateAnchor,rotateTribunal'||p.rotateAnchor!==true||p.rotateTribunal!==true||!Array.isArray(p.emergencyKeys)||p.emergencyKeys.length!==3)throw Error('EXTERNAL_POLICY');
 return JSON.stringify({anchor:p.anchor,emergencyKeys:p.emergencyKeys,governanceConfig:configText,rotateAnchor:true,rotateTribunal:true});
}
export function readExternalAnchorGate(configText,historyText,bundleText,witnessProof,identity,epoch,head,previous=null){
 if(process.env.CITADEL_EPHEMERAL_CI_ONLY!=='1'||typeof historyText!=='string'||Buffer.byteLength(historyText)>4*1024*1024||typeof bundleText!=='string'||typeof witnessProof!=='string'||!hex(identity)||!hex(head)||!Number.isSafeInteger(epoch)||epoch<0)throw Error('EXTERNAL_CONTEXT');
 const h=JSON.parse(historyText),last=h?.records?.at(-1),w=JSON.parse(witnessProof);
 if(!last||!w?.expected||typeof w.rosterText!=='string'||last.bundle!==bundleText||last.roster!==w.rosterText)throw Error('EXTERNAL_BUNDLE_BINDING');
 const v=verifyExternalRecoveryAnchorHistory(pinnedExternalAnchorConfig(configText),historyText,last.sequence,last.head);
 if(v.state!=='VERIFIED_EXTERNAL_RECOVERY_ANCHOR_HISTORY_EVIDENCE_ONLY'||v.last.governanceIdentity!==identity||v.last.governanceEpoch!==epoch||v.last.governanceHead!==head||v.last.bundleDigest!==hash(bundleText)||v.floor.minimumRosterEpoch!==w.expected.rosterEpoch||v.floor.minimumRosterHead!==w.expected.rosterHead)throw Error('EXTERNAL_STATE');
 if(previous&&(v.identity!==previous.identity||v.sequence<=previous.sequence||h.records[previous.sequence-1]?.head!==previous.head))throw Error('EXTERNAL_ANCESTRY');
 return v;
}
