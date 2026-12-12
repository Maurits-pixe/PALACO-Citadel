'use strict';
// Byte-only bounded ingress for recursive evidence. No arbitrary object graph input.
const assert=require('node:assert/strict'),crypto=require('node:crypto');
const T=require('./github-recursive-federation-v7211.cjs');
const DOMAIN='PALACO-CITADEL-RESOURCE-GOVERNANCE-V7212\0';
const LIMITS=Object.freeze({bytes:32*1024*1024,json_depth:64,structural_tokens:1000000,string_units:256*1024});
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const hash=(k,o)=>sha(DOMAIN+k+'\0'+JSON.stringify(o));
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function exact(o,keys){assert.ok(o&&Object.getPrototypeOf(o)===Object.prototype,'Plain resource record required');assert.deepEqual(Object.keys(o).sort(),[...keys].sort(),'Unexpected resource fields');}
function boundedCopy(bytes){
 assert.ok(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=LIMITS.bytes,'Evidence byte budget');
 return Buffer.from(bytes);
}
function scan(text){
 let quoted=false,escaped=false,units=0,maxString=0,maxDepth=0,tokens=0;
 const stack=[];
 for(let i=0;i<text.length;i++){
  const c=text.charCodeAt(i);
  if(quoted){
   if(!escaped&&c===34){quoted=false;maxString=Math.max(maxString,units);continue;}
   units++;assert.ok(units<=LIMITS.string_units,'JSON string budget');
   if(escaped){escaped=false;}else if(c===92){escaped=true;}
   continue;
  }
  if(c===34){quoted=true;units=0;continue;}
  if(c===123||c===91){
   stack.push(c===123?125:93);assert.ok(stack.length<=LIMITS.json_depth,'JSON depth budget');maxDepth=Math.max(maxDepth,stack.length);
  }else if(c===125||c===93){assert.equal(stack.pop(),c,'Unbalanced JSON structure');}
  else if(c!==44&&c!==58)continue;
  tokens++;assert.ok(tokens<=LIMITS.structural_tokens,'JSON structural token budget');
 }
 assert.ok(!quoted&&!escaped&&stack.length===0,'Unterminated JSON structure');
 return {json_depth:maxDepth,structural_tokens:tokens,max_string_units:maxString};
}
function decode(bytes){
 const text=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes),metrics=scan(text);
 const value=JSON.parse(text);
 // Exact ECMAScript JSON encoding; rejects duplicate keys, alternate escapes and extra whitespace.
 assert.equal(JSON.stringify(value)+'\n',text,'Non-exact evidence encoding');
 const stack=[value];let values=0;
 while(stack.length){
  const v=stack.pop();values++;assert.ok(values<=LIMITS.structural_tokens+1,'JSON value budget');
  if(v===null||typeof v!=='object')continue;
  for(const k of Object.keys(v)){
   assert.ok(!['__proto__','constructor','prototype'].includes(k),'Reserved evidence key');
   stack.push(v[k]);
  }
 }
 return {value,metrics:{...metrics,value_count:values}};
}
function policyDigest(){return hash('limits',LIMITS);}
function exclusionsDigest(roles){return hash('excluded-roles',roles);}
function groupPinsDigest(pins){return hash('group-pins',pins);}
function verifyBundle(bytes,anchors){
 const data=boundedCopy(bytes);
 exact(anchors,['bundle_sha256','policy_sha256','catalog_sha256','root_sha256','excluded_roles_sha256','group_pins_sha256']);
 for(const v of Object.values(anchors))assert.ok(hex(v),'Independent resource anchor required');
 assert.equal(anchors.policy_sha256,policyDigest(),'Resource policy mismatch');
 assert.equal(sha(data),anchors.bundle_sha256,'Independent bundle digest mismatch');
 const {value:e,metrics}=decode(data);
 exact(e,['schema','tree']);assert.equal(e.schema,'palaco.citadel.recursive-evidence-envelope/1');
 const t=e.tree;exact(t,['catalog','external_catalog_sha256','leaf_histories','groups','external_group_receipts','external_root_sha256','excluded_roles']);
 assert.equal(t.external_catalog_sha256,anchors.catalog_sha256,'Independent catalog mismatch');
 assert.equal(t.external_root_sha256,anchors.root_sha256,'Independent root mismatch');
 assert.ok(Array.isArray(t.excluded_roles)&&t.excluded_roles.length<=256,'Excluded role budget');
 assert.equal(exclusionsDigest(t.excluded_roles),anchors.excluded_roles_sha256,'Independent exclusion register mismatch');
 assert.ok(Array.isArray(t.external_group_receipts)&&t.external_group_receipts.length<=T.MAX_NODES,'Group pin budget');
 assert.equal(groupPinsDigest(t.external_group_receipts),anchors.group_pins_sha256,'Independent group pin register mismatch');
 const r=T.verifyTree(t);
 return Object.freeze({...r,schema:'palaco.citadel.verified-resource-governed-evidence/1',bundle_sha256:anchors.bundle_sha256,policy_sha256:anchors.policy_sha256,excluded_roles_sha256:anchors.excluded_roles_sha256,group_pins_sha256:anchors.group_pins_sha256,
 evidence_bytes:data.length,...metrics,byte_ingress_verified:true,structural_preflight_verified:true,external_exclusion_binding_verified:true,external_group_pin_binding_verified:true,
 hard_heap_limit_verified:false,cpu_time_limit_verified:false,scale_load_test_verified:false,external_exclusion_completeness_verified:false,authorization:'DENY',release_approved:false});
}
module.exports=Object.freeze({LIMITS,policyDigest,exclusionsDigest,groupPinsDigest,verifyBundle});
