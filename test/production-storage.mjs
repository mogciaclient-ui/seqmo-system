import assert from 'node:assert/strict';
import { Storage } from '@google-cloud/storage';
import { BigQuery } from '@google-cloud/bigquery';
import { GoogleAuth, Impersonated } from 'google-auth-library';
import { randomUUID } from 'node:crypto';
import { writeFile, mkdir } from 'node:fs/promises';
const projectId='seqmo-system', bucketName=projectId+'-seqmo-replays';
const marker='verification/'+randomUUID()+'.json';
const data=JSON.stringify({synthetic:true,verification:'runtime-storage-permissions'});
const checks=[];
async function impersonate(role) {
  const sourceClient=await new GoogleAuth({scopes:['https://www.googleapis.com/auth/cloud-platform']}).getClient();
  return new Impersonated({sourceClient,targetPrincipal:`seqmo-monitor-${role}@${projectId}.iam.gserviceaccount.com`,targetScopes:['https://www.googleapis.com/auth/cloud-platform'],lifetime:600});
}
const admin=new Storage({projectId});
let created=false;
try {
  const [metadata]=await admin.bucket(bucketName).getMetadata();
  assert.equal(metadata.iamConfiguration.publicAccessPrevention,'enforced');
  assert.equal(metadata.iamConfiguration.uniformBucketLevelAccess.enabled,true);
  const ingestion=new Storage({projectId,authClient:await impersonate('ingestion')});
  const dashboardAuth=await impersonate('dashboard');
  const dashboard=new Storage({projectId,authClient:dashboardAuth});
  const workerAuth=await impersonate('worker');
  const worker=new Storage({projectId,authClient:workerAuth});
  await ingestion.bucket(bucketName).file(marker).save(data,{resumable:false,contentType:'application/json',metadata:{customTime:new Date(Date.now()+3600000).toISOString()}});created=true;
  checks.push('ingestion runtime created its synthetic replay object');
  const [download]=await dashboard.bucket(bucketName).file(marker).download();assert.equal(download.toString(),data);
  checks.push('dashboard runtime read the same object');
  await assert.rejects(()=>dashboard.bucket(bucketName).file(marker+'.denied').save(data,{resumable:false}),error=>error.code===403);
  checks.push('dashboard runtime cannot create objects');
  for(const [name,authClient] of [['dashboard',dashboardAuth],['worker',workerAuth]]) {
    const client=new BigQuery({projectId,location:'asia-northeast1',authClient});
    const [rows]=await client.query({query:'SELECT COUNT(*) event_count FROM `seqmo-system.seqmo_monitor.security_events` WHERE received_at>=TIMESTAMP_SUB(CURRENT_TIMESTAMP(),INTERVAL 1 DAY)',maximumBytesBilled:'10485760'});
    assert.equal(typeof Number(rows[0].event_count),'number');checks.push(name+' runtime queried the production event table');
  }
  await worker.bucket(bucketName).file(marker).delete();created=false;
  checks.push('worker runtime deleted its verification object');
  await mkdir('output/verification',{recursive:true});
  await writeFile('output/verification/production-storage.json',JSON.stringify({passed:true,checks,finishedAt:new Date().toISOString()},null,2));
  console.log(JSON.stringify({passed:true,checks}));
} catch(error) {console.error(JSON.stringify({passed:false,code:error.code,message:error.message}));process.exitCode=1;}
finally {if(created) await admin.bucket(bucketName).file(marker).delete({ignoreNotFound:true}).catch(()=>{console.error('Synthetic object cleanup incomplete');process.exitCode=1;});await admin.bucket(bucketName).file(marker+'.denied').delete({ignoreNotFound:true}).catch(()=>undefined);}
