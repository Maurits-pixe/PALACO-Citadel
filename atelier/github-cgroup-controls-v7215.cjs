'use strict';
// Dedicated child cgroup under an explicitly delegated, trusted cgroup v2 parent.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const LIMITS=Object.freeze({memory_bytes:512*1024*1024,swap_bytes:0,pids:64,cpu_quota_us:100000,cpu_period_us:100000});
const controls=Object.freeze({'memory.max':String(LIMITS.memory_bytes),'memory.swap.max':'0','memory.oom.group':'1','pids.max':String(LIMITS.pids),'cpu.max':'100000 100000'});
const read=(dir,k)=>fs.readFileSync(path.join(dir,k),'utf8').trim();
function checkParent(dir){
 assert.equal(process.platform,'linux','Linux cgroup required');
 assert.ok(typeof dir==='string'&&path.isAbsolute(dir)&&path.resolve(dir)===dir,'Absolute canonical delegated cgroup required');
 const p=fs.realpathSync(dir);assert.equal(p,dir,'Symlinked cgroup path rejected');
 assert.ok(p.startsWith('/sys/fs/cgroup/'),'Dedicated delegated subtree required');
 assert.equal(fs.statfsSync(p).type,0x63677270,'cgroup v2 filesystem required');
 assert.ok(fs.statSync(p).isDirectory(),'Cgroup directory required');
 const controllers=read(p,'cgroup.subtree_control').split(/\s+/);
 for(const k of ['cpu','memory','pids'])assert.ok(controllers.includes(k),'Required delegated controller unavailable: '+k);
 return p;
}
function cleanup(dir){
 // Kill the entire controlled group, then require empty membership before removal.
 fs.writeFileSync(path.join(dir,'cgroup.kill'),'1');
 const deadline=Date.now()+2000;
 while(!read(dir,'cgroup.events').split('\n').includes('populated 0')){
  assert.ok(Date.now()<deadline,'Cgroup cleanup incomplete');
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,10);
 }
 fs.rmdirSync(dir);
}
function create(dir){
 const p=checkParent(dir),child=path.join(p,'palaco-v7215-'+crypto.randomBytes(16).toString('hex'));
 fs.mkdirSync(child,0o700);
 try{
  for(const [k,v] of Object.entries(controls)){fs.writeFileSync(path.join(child,k),v);assert.equal(read(child,k),v,'Cgroup control readback mismatch');}
  assert.equal(read(child,'cgroup.procs'),'','Cgroup not empty');
  assert.ok(read(child,'cgroup.events').split('\n').includes('populated 0'),'Cgroup not empty');
  for(const k of ['memory.peak','memory.events','cpu.stat','pids.events','cgroup.kill'])fs.accessSync(path.join(child,k),k==='cgroup.kill'?fs.constants.W_OK:fs.constants.R_OK);
  return child;
 }catch(e){try{cleanup(child);}catch(c){throw new Error('Cgroup setup and cleanup failed',{cause:c});}throw e;}
}
function stats(dir){
 for(const [k,v] of Object.entries(controls))assert.equal(read(dir,k),v,'Cgroup control changed');
 assert.ok(read(dir,'cgroup.events').split('\n').includes('populated 0'),'Cgroup still populated');
 function number(s){assert.ok(/^\d+$/.test(s),'Invalid cgroup metric');const n=Number(s);assert.ok(Number.isSafeInteger(n),'Cgroup metric overflow');return n;}
 function map(k){const out=Object.create(null);for(const line of read(dir,k).split('\n')){const [key,value,...extra]=line.split(/\s+/);assert.ok(key&&value&&!extra.length&&!Object.hasOwn(out,key),'Invalid cgroup metrics');out[key]=number(value);}return out;}
 const m=map('memory.events'),c=map('cpu.stat'),p=map('pids.events');
 for(const k of ['oom','oom_kill','max'])assert.equal(m[k],0,'Cgroup memory budget reached');
 assert.equal(p.max,0,'Cgroup PID budget reached');
 assert.ok(Number.isSafeInteger(c.usage_usec)&&c.usage_usec>=0,'Missing cgroup CPU metric');
 const peak=number(read(dir,'memory.peak'));assert.ok(peak>0&&peak<=LIMITS.memory_bytes,'Invalid cgroup memory peak');
 return Object.freeze({memory_peak_bytes:peak,cpu_usage_us:c.usage_usec,memory_oom_events:m.oom,memory_max_events:m.max,pids_max_events:p.max,empty_after_worker:true});
}
module.exports=Object.freeze({LIMITS,checkParent,create,cleanup,stats});
