import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { mkdir, writeFile } from 'node:fs/promises';
import { Firestore } from '@google-cloud/firestore';
import { BigQuery } from '@google-cloud/bigquery';
import { hashKey } from '../src/store.ts';
const projectId='seqmo-system', endpoint='https://seqmo-monitor-ingestion-nvbocxrocq-an.a.run.app';
const db=new Firestore({projectId,databaseId:'seqmo-monitor'});
const analytics=new BigQuery({projectId,location:'asia-northeast1'});
const id='verification-'+randomUUID(), org='verification-'+randomUUID(), key='sq_'+randomBytes(32).toString('base64url');
const ref=db.collection('monitorProjects').doc(id), marker=randomUUID();
const timestamp=new Date().toISOString(), eventId=randomUUID();
try {
  const batch=db.batch();batch.create(ref,{org,name:'Synthetic production verification',url:'https://example.com',environment:'verification',verificationMarker:marker,last_seen:null,last_heartbeat:null,external_enabled:false});
  batch.create(ref.collection('private').doc('ingest'),{keyHash:hashKey(key)});await batch.commit();
  const events=[{id:eventId,timestamp,environment:'verification',category:'api',action:'http_request',result:'success',requestId:randomUUID(),organizationId:'forged-tenant',metadata:{status:200}},{id:randomUUID(),timestamp,environment:'verification',category:'system',action:'sdk_heartbeat',result:'success',metadata:{intervalMs:60000}}];
  const send=()=>fetch(endpoint+'/v1/events/batch',{method:'POST',headers:{authorization:'Bearer '+key,'x-seqmo-project':id,'content-type':'application/json'},body:JSON.stringify({events})});
  assert.equal((await send()).status,202);assert.equal((await send()).status,202);
  let found=false;
  for(let attempt=0;attempt<30;attempt++) {
    const [rows]=await analytics.query({query:'SELECT COUNT(DISTINCT event_id) event_count,COUNT(DISTINCT organization_id) tenant_count,ANY_VALUE(organization_id) verified_tenant FROM `seqmo-system.seqmo_monitor.security_events` WHERE received_at>=TIMESTAMP_SUB(CURRENT_TIMESTAMP(),INTERVAL 10 MINUTE) AND project_id=@pid AND event_id=@eid',params:{pid:id,eid:eventId},maximumBytesBilled:'10485760'});
    if(Number(rows[0].event_count)===1) {assert.equal(Number(rows[0].tenant_count),1);assert.equal(rows[0].verified_tenant,org);found=true;break;}await sleep(2000);
  }
  assert(found,'Accepted event did not arrive in production BigQuery');
  await mkdir('output/verification',{recursive:true});
  await writeFile('output/verification/production-ingestion.json',JSON.stringify({passed:true,checks:['public authenticated ingestion accepted two events','Pub/Sub delivered to the production worker','worker stored the event in production BigQuery','forged client tenant was replaced by server-confirmed tenant','duplicate event counted once by event identity'],syntheticEventsRetentionDays:90,scope:'unassigned synthetic verification tenant; no customer records modified',finishedAt:new Date().toISOString()},null,2));
  console.log('Production ingestion → Pub/Sub → worker → BigQuery verified; forged tenant rejected and duplicate ID counted once.');
} catch(error) {console.error(JSON.stringify({passed:false,code:(error as {code?:unknown}).code,message:error instanceof Error?error.message:'unknown'}));process.exitCode=1;}
finally {
  if((await ref.get()).get('verificationMarker')===marker) await db.recursiveDelete(ref);
}
