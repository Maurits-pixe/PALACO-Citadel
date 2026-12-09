'use strict';
// Diagnostic sandbox only. Never imported by production verification.
const crypto=require('node:crypto');
const {createExperiment,MAX_MESSAGE_BYTES}=require('./github-ed25519-primitive-experiment-v7156.cjs');
const ordinary=b=>Buffer.isBuffer(b)&&Object.getPrototypeOf(b.buffer)===ArrayBuffer.prototype;
function install(){
 const original=crypto.verify,scope=createExperiment({native:original});
 let fallback=0;
 crypto.verify=function(...args){
  const [alg,message,publicKey,signature]=args;
  if(args.length!==4||alg!==null||!ordinary(message)||message.length>MAX_MESSAGE_BYTES||
   !ordinary(signature)||signature.length!==64||!(publicKey instanceof crypto.KeyObject)||
   publicKey.type!=='public'||publicKey.asymmetricKeyType!=='ed25519'){
   fallback++;return Reflect.apply(original,this,args);
  }
  return scope.verify({publicKey,message,signature});
 };
 process.on('exit',()=>{
  const stats=scope.stats();scope.close();
  process.stderr.write('[sandbox-primitive] '+JSON.stringify({...stats,fallback,scope_closed:true,authorization:'DENY',release_approved:false})+'\n');
 });
}
if(process.execArgv.some(x=>x.endsWith('github-historical-sandbox-preload-v7159.cjs'))&&require.main!==module)install();
module.exports={install};
