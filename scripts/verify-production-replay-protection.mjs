import {readFile,writeFile} from 'node:fs/promises';
import {Firestore} from '@google-cloud/firestore';
try {
 const c=JSON.parse(await readFile('.data/selmo-production-connection.json','utf8'));
 const headers={authorization:`Bearer ${c.ingestKey}`,'x-seqmo-project':c.projectId};
 const [control,replay]=await Promise.all(['/v1/control','/v1/replays'].map(path=>fetch(new URL(path,c.endpoint),{headers,signal:AbortSignal.timeout(15000)})));
 if(!control.ok||!replay.ok)throw Error('Production SDK configuration endpoint unavailable');
 const controls=await control.json(),config=await replay.json();
 const db=new Firestore({projectId:'seqmo-system',databaseId:'seqmo-monitor'});
 const project=db.collection('monitorProjects').doc(c.projectId);
 const notifications=(await project.collection('platform_config').doc('notifications').get()).data();
 const health=(await db.collection('runtimeHealth').get()).docs.map(d=>({component:d.id,status:d.get('status'),checkedAt:d.get('checkedAt')}));
 const result={passed:Array.isArray(controls.commands)&&controls.commands.length===0&&config.enabled===true,verifiedAt:new Date().toISOString(),projectId:c.projectId,controlEndpoint:control.status,noActiveRestrictions:controls.commands?.length===0,replayEndpoint:replay.status,replayEnabled:config.enabled===true,bufferMs:config.bufferMs,maxBytes:config.maxBytes,notifications:{criticalOnly:notifications?.routes?.every(r=>r.minSeverity==='critical')===true,recipients:notifications?.routes?.map(r=>r.email),monthlyReports:notifications?.monthlyReports},health};
 await writeFile('output/verification/production-replay-protection.json',JSON.stringify(result,null,2)+'\n');console.log(JSON.stringify(result));if(!result.passed)process.exitCode=1;
} catch(e){console.error(JSON.stringify({message:e.message}));process.exitCode=1;}
