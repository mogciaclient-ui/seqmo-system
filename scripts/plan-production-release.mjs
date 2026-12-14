import {readFile,writeFile} from 'node:fs/promises';
import {parseEnv} from 'node:util';
import {spawnSync} from 'node:child_process';
const image=process.argv[2];
if(!/^asia-northeast1-docker\.pkg\.dev\/seqmo-system\/seqmo\/monitor@sha256:[a-f0-9]{64}$/.test(image??'')) throw new Error('Provide the verified immutable image digest');
try {
  const config=await readFile('infra/production.tfvars','utf8');
  if(!/^image\s*=/m.test(config)) throw new Error('Existing deployment image setting missing');
  await writeFile('infra/production.tfvars',config.replace(/^image\s*=.*$/m,'image = '+JSON.stringify(image)));
  const local=parseEnv(await readFile('.env.local','utf8'));
  const env={...process.env,TF_DATA_DIR:process.cwd()+'/infra/.terraform-seqmo-system',TF_VAR_firebase_web_api_key:local.SEQMO_FIREBASE_WEB_API_KEY};
  const run=args=>{const r=spawnSync('/private/tmp/seqmo-tools/terraform',['-chdir=infra',...args],{env,encoding:'utf8',maxBuffer:20000000});if(r.status!==0)throw new Error('Terraform '+args[0]+' failed');return r.stdout;};
  run(['plan','-input=false','-no-color','-var-file=production.tfvars','-out=critical-notifications.tfplan']);
  const plan=JSON.parse(run(['show','-json','critical-notifications.tfplan']));
  const changes=(plan.resource_changes??[]).filter(r=>r.change.actions.join(',')!=='no-op').map(r=>({address:r.address,actions:r.change.actions}));
  console.log(JSON.stringify({changes,destructive:changes.some(r=>r.actions.includes('delete'))},null,2));
  if(changes.some(r=>r.actions.includes('delete')))throw new Error('Unexpected destructive operation: do not apply');
} catch(e){console.error(e.message);process.exitCode=1;}
