'use strict';
// v7.18 read-only full receipt archive audit against externally pinned inventory.
// Never fabricates remote custody from locally intact signed acknowledgments.
const fs=require('node:fs'),path=require('node:path');
const {canonical,sha}=require('./github-custodian-key-registry.cjs');
const {inspect}=require('./github-receipt-evidence-archive.cjs');
const HEX=/^[0-9a-f]{64}$/;
const DIR=/^receipt-([0-9a-f]{64})$/;
function exact(x,fields){return x!==null&&typeof x==='object'&&!Array.isArray(x)&&
 JSON.stringify(Object.keys(x).sort())===JSON.stringify([...fields].sort());}
function audit(root,expected,contexts){
 if(!expected||!exact(expected,['schema','entries','decision','publication',
 'release_approved','remote_custody_proven'])||
 expected.schema!=='palaco.citadel.atelier.external-receipt-inventory/1'||
 expected.decision!=='HOLD'||expected.publication!=='DENY'||
 expected.release_approved!==false||expected.remote_custody_proven!==false||
 !Array.isArray(expected.entries)||expected.entries.length<1||
 expected.entries.length>1000)
 throw Error('Missing independently pinned receipt inventory');
 const st=fs.lstatSync(root);
 if(!st.isDirectory()||st.isSymbolicLink())
 throw Error('Unsafe receipt archive root');
 const parent=fs.realpathSync(root),names=fs.readdirSync(parent).sort();
 if(names.some(n=>n.startsWith('.prepare-')||n==='.receipt-archive-lock'))
 throw Error('Unresolved or active receipt archive transaction');
 if(names.some(n=>!DIR.test(n)))throw Error('Unknown or uncommitted archive directory');
 const required=[],expectedHashes=new Map();
 for(const e of expected.entries){
  if(!exact(e,['proposal_id','manifest_sha256'])||
   !HEX.test(e.proposal_id||'')||!HEX.test(e.manifest_sha256||'')||
   expectedHashes.has(e.proposal_id))
   throw Error('Invalid or duplicate externally pinned receipt inventory entry');
  required.push('receipt-'+e.proposal_id);
  expectedHashes.set(e.proposal_id,e.manifest_sha256);
 }
 if(JSON.stringify([...required].sort())!==JSON.stringify(names))
 throw Error('Receipt archive missing, unexpected or rolled back versus external inventory');
 if(!contexts||typeof contexts!=='object')throw Error('Missing independently supplied trust contexts');
 const records=[],ids=new Set();
 for(const name of names){
  const id=DIR.exec(name)[1],c=contexts[id];
  if(!c||!Array.isArray(c.trusts)||c.trusts.length!==2||!c.ctx)
   throw Error('Missing trust configuration for receipt archive');
  const result=inspect(path.join(parent,name),c.trusts,c.ctx,c.spentReceipts||[]);
  if(result.manifest_sha256!==expectedHashes.get(id))
   throw Error('Receipt archive differs from independently pinned manifest');
  for(const r of result.verified.receipts){
   if(ids.has(r.receipt_id))throw Error('Replayed receipt ID across separate archives');
   ids.add(r.receipt_id);
  }
  records.push({proposal_id:id,manifest_sha256:result.manifest_sha256,
    proposal_sha256:result.manifest.proposal_sha256,
    receipt_ids:result.verified.receipts.map(r=>r.receipt_id),
    proposed_head_sha256:result.manifest.proposed_head_sha256});
 }
 const inventorySha=sha(canonical(expected)),aggregate=sha(canonical(records));
 return {schema:'palaco.citadel.atelier.read-only-receipt-archive-audit/1',
  result:'PINNED_LOCAL_RECEIPT_INVENTORY_VERIFIED',
  archive_count:records.length,unique_receipt_count:ids.size,
  inventory_sha256:inventorySha,aggregate_sha256:aggregate,records,
  archival_completeness_relative_to_pin:true,
  external_custody_proven:false,independent_recipient_custody_proven:false,
  recovery_authorized:false,transfer_performed:false,
  decision:'HOLD',publication:'DENY',release_approved:false,evidence_usable:false,
  limitation:'Completeness is relative to externally supplied immutable inventory; signing keys, remote custody and long-term retention remain unproven'};
}
module.exports={audit};
