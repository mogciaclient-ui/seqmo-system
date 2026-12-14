import {readFile} from 'node:fs/promises';
import {parseEnv} from 'node:util';
import {spawnSync} from 'node:child_process';
import {updateRecord} from '../src/platform/repository.ts';
try {
 const env=parseEnv(await readFile('.env.local','utf8'));
 for(const [key,value] of Object.entries(env))if(key.startsWith('SEQMO_')||key.startsWith('GOOGLE_CLOUD_'))process.env[key]=value;
 const audit=spawnSync('gcloud',['secrets','versions','access','latest','--secret=seqmo-monitor-audit','--project=seqmo-system'],{encoding:'utf8'});
 if(audit.status)throw Error('Audit credential unavailable');process.env.SEQMO_AUDIT_SECRET=audit.stdout.trim();
 const connection=JSON.parse(await readFile('.data/selmo-production-connection.json','utf8'));
 await updateRecord({system:true},connection.projectId,'config','ai_schedule','read',true,'ai_scheduled_verification_requested',previous=>({...previous,lastRun:0}));
 console.log('Scheduled analysis prepared; the production scheduler will execute it.');
} catch(e){console.error(e instanceof Error?e.message:'verification preparation failed');process.exitCode=1;}
