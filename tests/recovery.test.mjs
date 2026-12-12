import test from 'node:test';
import assert from 'node:assert/strict';
import { quotaPause, resumeReview } from '../adapters/cloudflare-workflow/recovery.mjs';

const headSha = 'a'.repeat(40);
const base = { repo: { id: 42 }, ref: 'main' };
const payload = { owner: 'org', repo: 'project', prNumber: 4, installationId: 8, headSha, mode: 'review' };
const review = { state: 'open', draft: false, head: {sha: headSha}, base };
const attempts = [{provider:'opencode', reason:'quota_exhausted'}, {provider:'deepseek', reason:'quota_exhausted'}];
const pause = quotaPause(payload, attempts, review, 100);
const ready = { persistent:true, configured:['opencode','deepseek'], providers: {
  opencode: {state:'down', updatedAt:200}, deepseek:{state:'up',updatedAt:201}} };

async function run({health=ready, pr=review, error}={}) {
  const calls=[];
  const sleeps=[];
  const step = {do: (_,fn)=>fn(), sleep: async (_,duration)=>sleeps.push(duration)};
  const result=await resumeReview({
    payload, pause, step, health:async()=>health, current:async()=>pr,
    create:async input=>{calls.push(input); if (error) throw error;},
  });
  return {calls, sleeps, result};
}

test('a current quota outage can pause once, never an authorization failure, draft or forced review',()=>{
  assert.equal(pause.repoId,42);
  for (const opts of [{recovery:true},{forceProvider:true},{allowDraft:true},{mode:'dismiss'}])
    assert.equal(quotaPause({...payload,...opts}, attempts, review,100), null);
  for (const reasons of [[],undefined,[{provider:'deepseek',reason:'auth_failed'}]])
    assert.equal(quotaPause(payload,reasons,review,100),null);
  assert.equal(quotaPause(payload,attempts,{...review,draft:true},100),null);
});

test('only a newer healthy channel starts a fresh normal review, with idempotent identity',async()=>{
  const {calls, sleeps}=await run();
  assert.equal(calls.length,1);
  assert.equal(sleeps.length,1);
  assert.deepEqual(calls[0].params,{...payload,recovery:{repoId:42,base:'main'}});
  assert.ok(calls[0].id.includes(headSha));
  const duplicate=await run({error:new Error('instance already exists')});
  assert.equal(duplicate.result.status,'already_queued');
  assert.equal(duplicate.calls[0].id,calls[0].id);
  await assert.rejects(run({error:new Error('unavailable')}),/unavailable/);
});

test('old, unknown or unavailable health cannot spend review quota',async()=>{
  for(const health of [{...ready,persistent:false},{...ready,configured:['opencode']},
      {...ready,providers:{}},{...ready,providers:{deepseek:{state:'up',updatedAt:99}}},
      {...ready,providers:{deepseek:{state:'half_open',updatedAt:200}}}]) {
    const {calls,sleeps,result}=await run({health});
    assert.equal(calls.length,0);
    assert.equal(result.status,'recovery_expired');
    assert.ok(sleeps.length>0 && sleeps.length<=8);
  }
});

test('closed, moved, retargeted, draft or updated PRs cannot be requeued',async()=>{
  for (const changes of [{state:'closed'},{draft:true},{head:{sha:'d'.repeat(40)}},
      {base:{...base,ref:'release'}},{base:{...base,repo:{id:123}}}]) {
    const {calls,result}=await run({pr:{...review,...changes}});
    assert.equal(calls.length,0);
    assert.equal(result.status,'skipped');
  }
});
