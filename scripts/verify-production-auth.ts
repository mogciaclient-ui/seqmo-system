import { readFile, writeFile } from 'node:fs/promises';
import { Firestore } from '@google-cloud/firestore';
import { BigQuery } from '@google-cloud/bigquery';
try {
 const source=JSON.parse(await readFile('.data/firebase-auth-source.json','utf8'));
 const db=new Firestore({projectId:'seqmo-system',databaseId:'seqmo-monitor'});
 const connection=await db.collection('runtimeHealth').doc('firebaseAuth-'+source.projectId).get();
 const [rows]=await new BigQuery({projectId:'seqmo-system',location:'asia-northeast1'}).query({
  query:'SELECT COUNT(*) stored_rows,COUNT(DISTINCT event_id) failures,COUNTIF(actor_id IS NOT NULL OR JSON_VALUE(payload, \'$.sessionId\') IS NOT NULL) identified_failures FROM `seqmo-system.seqmo_monitor.security_events` WHERE received_at >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(),INTERVAL 1 DAY) AND organization_id=@org AND project_id=@pid AND action="login_failed"',
  params:{org:source.organizationId,pid:source.projectId},maximumBytesBilled:'10485760'});
 const result={passed:connection.get('status')==='connected'&&Number(rows[0].failures)>0&&Number(rows[0].identified_failures)===0&&Number(rows[0].stored_rows)===Number(rows[0].failures),
  sourceProject:source.sourceProject,monitorProjectId:source.projectId,status:connection.get('status')??'pending',
  checkedAt:connection.get('checkedAt')??null,uniqueFailures:Number(rows[0].failures),storedRows:Number(rows[0].stored_rows),identifiedFailures:Number(rows[0].identified_failures),verifiedAt:new Date().toISOString()};
 await writeFile('output/verification/production-auth-ingestion.json',JSON.stringify(result,null,2));console.log(JSON.stringify(result));
 if(!result.passed)process.exitCode=1;
} catch(e){console.error(JSON.stringify({message:e instanceof Error?e.message:'verification failed'}));process.exitCode=1;}
