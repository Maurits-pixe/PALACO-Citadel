'use strict';
// v7.81 — diagnostic-only loader. Does not alter tracked evidence or authorizations.
const fs=require('node:fs');
const Module=require('node:module');
const path=require('node:path');
const previous=Module._extensions['.cjs']||Module._extensions['.js'];
if(typeof previous!=='function')throw Error('Missing standard CommonJS loader');
const target='github-checkpoint-attestation-witness-continuity.test.cjs';
Module._extensions['.cjs']=function(module,filename){
 if(path.basename(filename)!==target)return previous(module,filename);
 const source=fs.readFileSync(filename,'utf8');
 const marks=[...source.matchAll(/^const v(\d+)Checked([AB])=/gm)];
 if(marks.length<6)throw Error('Missing fixture checkpoints');
 const instrumented=source.replace(/^const v(\d+)Checked([AB])=/gm,
  (_,v,side)=>`process.stderr.write('[fixture-trace] v${v} Checked${side} start\\n');\nconst v${v}Checked${side}=`);
 process.stderr.write('[fixture-trace] loading '+target+'; checkpoints='+marks.length+'\\n');
 const first="test('two signed attestation witnesses form a hash-linked HOLD-only continuity',()=>{\n const r=v45Check();";
 const count=instrumented.split(first).length-1;
 if(count!==1)throw Error('Missing unique first historical regression marker');
 const measured=instrumented.replace(first,first.replace(' const r=v45Check();',
  " const __palacoStart=process.hrtime.bigint(); process.stderr.write('[fixture-trace] first v45Check start\\n');\n"+
  " const r=v45Check();\n process.stderr.write('[fixture-trace] first v45Check complete ms='+Number(process.hrtime.bigint()-__palacoStart)/1e6+'\\n');"));
 return module._compile(measured,filename);
};
