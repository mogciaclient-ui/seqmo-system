import {readFile,writeFile} from 'node:fs/promises';
import {Firestore} from '@google-cloud/firestore';
try {
 const connection=JSON.parse(await readFile('.data/selmo-production-connection.json','utf8'));
 const db=new Firestore({projectId:'seqmo-system',databaseId:'seqmo-monitor'});
 const project=db.collection('monitorProjects').doc(connection.projectId);
 const config=await project.collection('platform_config').doc('ai').get();
 const analyses=await project.collection('platform_analyses').orderBy('updatedAt','desc').limit(10).get();
 const latest=analyses.docs.find(doc=>doc.get('trigger')==='scheduled' && Date.parse(doc.get('createdAt'))>=Date.now()-30*60_000);
 const result={passed:Boolean(latest)&&config.get('enabled')===true&&config.get('intervalHours')===6,intervalHours:config.get('intervalHours'),
   analysisId:latest?.id??null,trigger:latest?.get('trigger')??null,tokens:latest?.get('tokens')??null,groundedEvidenceCount:latest?.get('evidenceIds')?.length??0,verifiedAt:new Date().toISOString()};
 await writeFile('output/verification/production-ai-schedule.json',JSON.stringify(result,null,2));console.log(JSON.stringify(result));if(!result.passed)process.exitCode=1;
} catch(e){console.error(JSON.stringify({message:e instanceof Error?e.message:'verification failed'}));process.exitCode=1;}
