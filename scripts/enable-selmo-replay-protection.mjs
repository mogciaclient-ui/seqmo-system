import {readFile,writeFile} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import {Firestore} from '@google-cloud/firestore';
const cli='/opt/homebrew/bin/vercel';
const connection=JSON.parse(await readFile('.data/selmo-production-connection.json','utf8'));
const run=(args,input)=>{const result=spawnSync(cli,args,{input,encoding:'utf8',maxBuffer:2000000});if(result.status!==0)throw Error('Vercel '+args[0]+' '+args[1]+' failed');return result.stdout;};
try {
 const db=new Firestore({projectId:'seqmo-system',databaseId:'seqmo-monitor'});
 const commands=await db.collection('monitorProjects').doc(connection.projectId).collection('platform_protections').where('status','in',['approved','applied','release_pending']).limit(1).get();
 if(!commands.empty)throw Error('Existing protection commands must be reviewed before activation');
 // Dedicated allowlists activate this tenant without decrypting or replacing the existing secret map.
 const listed=run(['env','ls','production','--project','selmo-v1','--scope','mogcia-client']);
 for(const name of ['SEQMO_PROTECTION_ORGANIZATIONS','SEQMO_REPLAY_ORGANIZATIONS']) {
   if(listed.includes(name))throw Error('Activation allowlist already exists; review it before changing');
 }
 for(const name of ['SEQMO_PROTECTION_ORGANIZATIONS','SEQMO_REPLAY_ORGANIZATIONS'])run(['env','add',name,'production','--project','selmo-v1','--scope','mogcia-client'],connection.organizationId);
 await writeFile('.data/selmo-production-connection.json',JSON.stringify({...connection,protection:true,replay:true},null,2)+'\n',{mode:0o600});
 console.log(JSON.stringify({updated:true,projectId:connection.projectId,protection:true,replay:true,otherMappingsPreserved:true,requiresDeployment:true}));
} catch(e){console.error(JSON.stringify({message:e.message}));process.exitCode=1;}
