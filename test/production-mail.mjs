// Creates its own synthetic verification records and sends exactly one idempotent test email.
// Run only with explicit recipient authorization. No security alert is fabricated.
import { Firestore } from '@google-cloud/firestore';
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { mkdir,writeFile } from 'node:fs/promises';
const recipient=process.env.SEQMO_TEST_EMAIL_TO;
if(!recipient || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(recipient)) throw new Error('Set the explicitly authorized SEQMO_TEST_EMAIL_TO');
const db=new Firestore({projectId:'seqmo-system',databaseId:'seqmo-monitor'});
const id='mail-verification-'+randomUUID(), org='mail-verification-'+randomUUID(), marker=randomUUID();
const project=db.collection('monitorProjects').doc(id), organization=db.collection('organizations').doc(org);
const deliveryId='test-'+randomUUID(), delivery=project.collection('platform_deliveries').doc(deliveryId);
const at=new Date().toISOString();let completed=false;
try {
  const batch=db.batch();
  batch.create(organization,{name:'Synthetic mail verification',verificationMarker:marker});
  batch.create(project,{org,name:'Synthetic mail verification',url:'https://example.com',environment:'verification',external_enabled:false,last_seen:null,last_heartbeat:null,verificationMarker:marker});
  batch.create(delivery,{id:deliveryId,version:1,createdAt:at,updatedAt:at,recipient,audience:'operator',status:'pending',attempts:0,nextAttempt:Date.now(),subject:'[seQmo.] メール通知の接続テスト',body:'seQmo.のメール通知設定を確認するためのテストメールです。\n実際のセキュリティ警告ではありません。\nこのメールへの対応は不要です。'});
  await batch.commit();
  for(let attempt=0;attempt<150;attempt++) {
    const record=await delivery.get();const data=record.data();
    if(attempt%15===0) console.log(JSON.stringify({phase:'waiting_for_delivery',status:data?.status??'missing',attempts:data?.attempts??0}));
    if(['failed','bounced','complained'].includes(data?.status)) throw new Error('Test delivery returned '+data.status);
    if(data?.status==='delivered') {
      if(!data.providerId || !data.deliveryEvents?.some(event=>event.status==='delivered')) throw new Error('Delivery evidence is incomplete');
      await mkdir('output/verification',{recursive:true});
      await writeFile('output/verification/production-mail.json',JSON.stringify({passed:true,provider:'Resend',checks:['production worker dispatched the authorized test email','Resend accepted the email','the signed production webhook recorded email.delivered'],attempts:data.attempts,recipientDomain:recipient.split('@')[1],finishedAt:new Date().toISOString()},null,2));
      console.log('Authorized test email accepted and delivery confirmed through signed production webhook.');completed=true;break;
    }
    await sleep(2000);
  }
  if(!completed) throw new Error('Timed out waiting for production email delivery evidence');
} catch(error) {
  const state=await delivery.get().catch(()=>null);
  const result={passed:false,provider:'Resend',status:state?.get('status')??'unknown',providerId:state?.get('providerId')??null,attempts:state?.get('attempts')??0,recipientDomain:recipient.split('@')[1],code:error.code,message:error.message,finishedAt:new Date().toISOString()};
  await mkdir('output/verification',{recursive:true});
  await writeFile('output/verification/production-mail.json',JSON.stringify(result,null,2));
  console.error(JSON.stringify(result));process.exitCode=1;
}
finally {
  const state = await delivery.get();
  const retain = !completed && state.get('status') === 'accepted';
  if (retain) {
    await mkdir('output/verification',{recursive:true});
    await writeFile(`output/verification/production-mail-pending-${recipient.split('@')[1]}.json`,JSON.stringify({projectId:id,organizationId:org,deliveryId,verificationMarker:marker,providerId:state.get('providerId'),status:'accepted',note:'Retained for a delayed delivery webhook; no resend performed.'},null,2));
  }
  // Accepted mail remains traceable when the provider's delivery event is delayed.
  const current=await project.get();
  if(!retain && current.get('verificationMarker')===marker) {
    await delivery.set({status:completed?'delivered':'cancelled',nextAttempt:Number.MAX_SAFE_INTEGER},{merge:true});
    await db.recursiveDelete(project);
  }
  if(!retain && (await organization.get()).get('verificationMarker')===marker) await db.recursiveDelete(organization);
}
