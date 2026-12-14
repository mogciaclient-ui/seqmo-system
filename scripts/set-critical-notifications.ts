import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdir,writeFile } from 'node:fs/promises';
import { firestore } from '../src/cloud/clients.ts';
import { orgRef, auditRef, authorizeTransaction } from '../src/cloud/organizations.ts';
import { auditHash,contentHash,updateRecord } from '../src/platform/repository.ts';
import { notificationConfigSchema } from '../src/platform/notification-config.ts';
process.env.GOOGLE_CLOUD_PROJECT='seqmo-system';process.env.SEQMO_FIRESTORE_DATABASE='seqmo-monitor';process.env.SEQMO_BACKEND='gcp';
const organization='mogcia';
const config=notificationConfigSchema.parse({routes:[{email:'mogcia.client@gmail.com',audience:'operator',minSeverity:'critical'}],monthlyReports:false});
try {
  const secret=spawnSync('gcloud',['secrets','versions','access','latest','--secret=seqmo-monitor-audit','--project=seqmo-system'],{encoding:'utf8'});
  if(secret.status!==0) throw new Error('Cannot access the audit key; no settings were changed');
  process.env.SEQMO_AUDIT_SECRET=secret.stdout.trim();
  const db=firestore(), org=orgRef(organization),ref=org.collection('platform_config').doc('notifications'),head=org.collection('auditHeads').doc('platform');
  const owner=(await org.collection('members').where('role','==','Owner').get());assert.equal(owner.size,1);
  const access={uid:owner.docs[0].get('uid'),org:organization,name:'MOGCIA',role:'Owner' as const,audience:'operator' as const};
  await db.runTransaction(async tx=>{
    await authorizeTransaction(tx,access,'configure');
    const [before,chain]=await tx.getAll(ref,head);const now=new Date().toISOString();
    const next={...config,id:'notifications',version:Number(before.get('version')??0)+1,createdAt:before.get('createdAt')??now,updatedAt:now};
    const payload=JSON.stringify({project:'organization-defaults',kind:'config',target:'notifications',action:'organization_notification_defaults_updated',actor:access.uid,at:now,beforeHash:contentHash(before.data()??null),afterHash:contentHash(next)});
    const previousHash=chain.get('hash')??'',hash=auditHash(previousHash,payload);
    tx.set(ref,next);tx.set(head,{hash,at:now});tx.create(auditRef(organization),{actor:access.uid,project:'organization-defaults',action:'organization_notification_defaults_updated',target:'notifications',created:now,payload,previousHash,hash,retentionAt:new Date(Date.now()+365*86400000)});
  });
  const projects=await db.collection('monitorProjects').where('org','==',organization).get();
  for(const project of projects.docs) await updateRecord(access,project.id,'config','notifications','configure',false,'notification_critical_only',()=>config);
  assert.deepEqual(notificationConfigSchema.parse((await ref.get()).data()),config);
  for(const project of projects.docs) assert.deepEqual(notificationConfigSchema.parse((await project.ref.collection('platform_config').doc('notifications').get()).data()),config);
  const result={passed:true,organization,minSeverity:'critical',monthlyReports:false,existingSystemsUpdated:projects.size,organizationDefaultStored:true,auditRecorded:true,verifiedAt:new Date().toISOString()};
  await mkdir('output/verification',{recursive:true});await writeFile('output/verification/critical-notifications.json',JSON.stringify(result,null,2));console.log(JSON.stringify(result));
} catch(error) {console.error(JSON.stringify({code:(error as {code?:unknown}).code,message:error instanceof Error?error.message:'unknown'}));process.exitCode=1;}
