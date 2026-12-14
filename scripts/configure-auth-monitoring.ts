import { writeFile } from 'node:fs/promises';
import { firestore } from '../src/cloud/clients.ts';
import { addProject } from '../src/cloud/projects.ts';
process.env.GOOGLE_CLOUD_PROJECT='seqmo-system'; process.env.SEQMO_BACKEND='gcp';
try {
 const db=firestore(), org='mogcia';
 const owners=await db.collection('organizations').doc(org).collection('members').where('role','==','Owner').get();
 if(owners.size!==1 || owners.docs[0].get('audience')!=='operator') throw Error('Expected existing MOGCIA operator owner');
 const name='selmo 認証基盤'; const existing=await db.collection('monitorProjects').where('org','==',org).where('name','==',name).get();
 const id=existing.empty?(await addProject({uid:owners.docs[0].get('uid'),org,role:'Owner',name:'MOGCIA',audience:'operator'},name,'https://selmo-v1.vercel.app','production')).id:existing.docs[0].id;
 const source={sourceProject:'selmo-production',view:'projects/selmo-production/locations/global/buckets/_Default/views/seqmo-auth',organizationId:org,projectId:id,environment:'production'};
 await writeFile('.data/firebase-auth-source.json',JSON.stringify(source,null,2),{mode:0o600});
 console.log(JSON.stringify({projectId:id,sourceProject:source.sourceProject,organization:org}));
} catch(e) {console.error(e instanceof Error?e.message:'setup failed');process.exitCode=1;}
