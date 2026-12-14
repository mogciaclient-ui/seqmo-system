import {readFile} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import {updateRecord} from '../src/platform/repository.ts';
process.env.GOOGLE_CLOUD_PROJECT='seqmo-system';process.env.SEQMO_FIRESTORE_DATABASE='seqmo-monitor';process.env.SEQMO_BACKEND='gcp';
try {
 const connection=JSON.parse(await readFile('.data/selmo-production-connection.json','utf8'));
 const secret=spawnSync('gcloud',['secrets','versions','access','latest','--secret=seqmo-monitor-audit','--project=seqmo-system'],{encoding:'utf8'});
 if(secret.status!==0)throw Error('Audit credential unavailable; no settings changed');
 process.env.SEQMO_AUDIT_SECRET=secret.stdout.trim();
 await updateRecord({system:true},connection.projectId,'config','replay','configure',true,'owner_requested_replay_activation',previous=>({...previous,enabled:true,retentionDays:7,explainedToCustomer:true,maskAllInputs:true,maskAllText:true,bufferMs:60000,maxBytes:500000,errorOnly:true,authorization:'Owner requested implementation; sensitive fields excluded per development specification'}));
 console.log(JSON.stringify({enabled:true,retentionDays:7,errorOnly:true,masked:true}));
} catch(e){console.error(JSON.stringify({message:e instanceof Error?e.message:'Activation failed'}));process.exitCode=1;}
