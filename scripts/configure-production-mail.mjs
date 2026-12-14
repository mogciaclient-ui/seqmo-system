import { readFile, writeFile } from 'node:fs/promises';
import { parseEnv } from 'node:util';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
const project='seqmo-system', region='asia-northeast1';
function command(binary,args,options={}) {
  const r=spawnSync(binary,args,{encoding:'utf8',maxBuffer:20*1024*1024,...options});
  if(r.status!==0) throw new Error(`${binary} ${args[0]} failed: ${(r.stderr||'').slice(-1800)}`);
  return r.stdout;
}
const cloud=(args,options)=>command('gcloud',[...args,'--project',project,'--quiet'],options);
try {
  const local=parseEnv(await readFile('.env.local','utf8'));
  if(!/^re_[A-Za-z0-9_-]+$/.test(local.SEQMO_RESEND_API_KEY??'')) throw new Error('SEQMO_RESEND_API_KEY is missing or invalid');
  if(!/^whsec_[A-Za-z0-9+/=_-]+$/.test(local.SEQMO_RESEND_WEBHOOK_SECRET??'')) throw new Error('SEQMO_RESEND_WEBHOOK_SECRET is missing or invalid');
  if(!local.SEQMO_EMAIL_FROM || /[\r\n]/.test(local.SEQMO_EMAIL_FROM) || !/[^\s<>@]+@[^\s<>@]+\.[^\s<>@]+/.test(local.SEQMO_EMAIL_FROM)) throw new Error('SEQMO_EMAIL_FROM is missing or invalid');
  if(!local.SEQMO_FIREBASE_WEB_API_KEY) throw new Error('Existing Firebase Web API key is required to preserve authentication');
  const dashboard=JSON.parse(cloud(['run','services','describe','seqmo-monitor-dashboard','--region',region,'--format=json']));
  const worker=JSON.parse(cloud(['run','services','describe','seqmo-monitor-worker','--region',region,'--format=json']));
  const container=dashboard.spec.template.spec.containers[0], workerEnv=worker.spec.template.spec.containers[0].env;
  const secrets={};
  for(const env of [...container.env,...workerEnv]) if(['SEQMO_AUDIT_SECRET','SEQMO_AI_API_KEY','SEQMO_RESEND_WEBHOOK_SECRET'].includes(env.name)&&env.valueFrom?.secretKeyRef?.name) secrets[env.name]=env.valueFrom.secretKeyRef.name;
  if(!secrets.SEQMO_AUDIT_SECRET) throw new Error('Existing production audit secret reference must be preserved');
  for(const [name,value] of [['seqmo-monitor-resend-api-key',local.SEQMO_RESEND_API_KEY],['seqmo-monitor-resend-webhook',local.SEQMO_RESEND_WEBHOOK_SECRET]]) {
    const known=JSON.parse(cloud(['secrets','list','--filter','name:'+name,'--format=json'])).some(item=>item.name.split('/').at(-1)===name);
    if(!known) cloud(['secrets','create',name,'--replication-policy=automatic']);
    cloud(['secrets','versions','add',name,'--data-file=-'],{input:value});
    console.log('Secret stored: '+name+' (value hidden)');
  }
  secrets.SEQMO_RESEND_WEBHOOK_SECRET='seqmo-monitor-resend-webhook';
  const values={project_id:project,region,configure_firebase:false,image:container.image,platform_secret_names:secrets,
    email:{from:local.SEQMO_EMAIL_FROM,secret_name:'seqmo-monitor-resend-api-key'},
    ai_model:container.env.find(e=>e.name==='SEQMO_AI_MODEL')?.value??'',
    cloudflare_secret_names:(workerEnv.find(e=>e.name==='SEQMO_CLOUDFLARE_ALLOWED_SECRETS')?.value??'').split(',').filter(Boolean)};
  // This file contains only secret IDs and nonsecret deployment settings, and is gitignored.
  await writeFile('infra/production.tfvars',Object.entries(values).map(([k,v])=>`${k} = ${JSON.stringify(v)}`).join('\n')+'\n',{mode:0o600});
  const env={...process.env,TF_DATA_DIR:resolve('infra/.terraform-seqmo-system'),TF_VAR_firebase_web_api_key:local.SEQMO_FIREBASE_WEB_API_KEY};
  const tf='/private/tmp/seqmo-tools/terraform';
  command(tf,['-chdir=infra','plan','-input=false','-no-color','-var-file=production.tfvars','-out=mail.tfplan'],{env});
  const plan=JSON.parse(command(tf,['-chdir=infra','show','-json','mail.tfplan'],{env}));
  const changes=(plan.resource_changes??[]).filter(r=>r.change.actions.join(',')!=='no-op').map(r=>({address:r.address,actions:r.change.actions}));
  console.log(JSON.stringify({changes,destructive:changes.some(r=>r.actions.includes('delete'))},null,2));
  if(changes.some(r=>r.actions.includes('delete'))) throw new Error('Do not apply: unexpected delete or replacement');
} catch(error) {console.error(error instanceof Error?error.message:'Configuration failed');process.exitCode=1;}
