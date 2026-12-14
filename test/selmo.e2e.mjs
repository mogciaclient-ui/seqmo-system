import assert from 'node:assert/strict';
import { readFile, mkdtemp, rm, writeFile, mkdir } from 'node:fs/promises';
import { parseEnv } from 'node:util';
import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import { randomBytes, randomUUID, createHmac } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { resolve, join } from 'node:path';
import { tmpdir } from 'node:os';
const target = resolve(process.env.SEQMO_SELMO_PATH ?? '.integrations/selmo-v1');
if (!process.env.SEQMO_SELMO_ENV_FILE) throw new Error('Set SEQMO_SELMO_ENV_FILE; secrets are never printed or copied. This test creates and removes its own temporary records and requires operator authorization.');
const configuration = parseEnv(await readFile(process.env.SEQMO_SELMO_ENV_FILE, 'utf8'));
const require = createRequire(join(target, 'package.json'));
const { createClient } = require('@supabase/supabase-js');
const { cert, initializeApp } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const db = createClient(configuration.SUPABASE_URL, configuration.SUPABASE_SECRET_KEY, { auth: { persistSession: false, autoRefreshToken: false } });
const auth = getAuth(initializeApp({ credential: cert({ projectId: configuration.FIREBASE_PROJECT_ID, clientEmail: configuration.FIREBASE_CLIENT_EMAIL, privateKey: configuration.FIREBASE_PRIVATE_KEY.replace(/\\n/g, '\n') }) }, 'seqmo-selmo-verification'));
const temporary = await mkdtemp(join(tmpdir(), 'seqmo-selmo-'));
const suffix = randomBytes(6).toString('hex');
const ids = { organization: randomUUID(), department: randomUUID(), employee: randomUUID(), user: randomUUID() };
const password = randomBytes(24).toString('base64url'), actorSecret = randomBytes(32).toString('hex');
const monitor = 'http://127.0.0.1:3370', business = 'http://127.0.0.1:3371';
const children = []; let firebaseUid; const checks = [];
function start(cwd, executable, args, env) { children.push(spawn(executable, args, { cwd, env: { ...process.env, ...env }, stdio: 'ignore' })); }
async function waitFor(callback) { for (let i=0;i<140;i++) { try { if (await callback()) return; } catch {} await sleep(250); } throw new Error('Timed out waiting for actual selmo protection'); }
async function insert(table, data) { const result = await db.from(table).insert(data); if(result.error) throw new Error(`Temporary fixture insert failed: ${table}: ${result.error.message}`); }
try {
  await insert('organizations', { id: ids.organization, name: 'seQmo verification ' + suffix });
  await insert('departments', { id: ids.department, organization_id: ids.organization, name: 'Temporary verification' });
  await insert('employees', { id: ids.employee, organization_id: ids.organization, primary_department_id: ids.department, name: 'Temporary verification', status: 'active' });
  const email = `seqmo-selmo-${suffix}@example.com`;
  firebaseUid = (await auth.createUser({ email, password, emailVerified: true })).uid;
  await insert('app_users', { id: ids.user, firebase_uid: firebaseUid, organization_id: ids.organization, employee_id: ids.employee, email, role: 'organization_admin', status: 'active' });
  await insert('app_user_departments', { app_user_id: ids.user, department_id: ids.department, is_primary: true });
  const env = { SEQMO_BACKEND: 'local', SEQMO_DB: join(temporary, 'monitor.sqlite'), SEQMO_SERVICE_ROLE: 'dashboard', SEQMO_ADMIN_PASSWORD: password, SEQMO_SESSION_SECRET: randomBytes(32).toString('hex'), SEQMO_AUDIT_SECRET: randomBytes(32).toString('hex'), SEQMO_DASHBOARD_ORIGIN: monitor };
  Object.assign(process.env, env);
  const { store, createProject } = await import('../src/store.ts');
  const { id, key } = createProject(store(), 'selmo-test', 'Verification', 'Actual selmo-v1', business, 'development');
  const { requestProtection, transitionProtection } = await import('../src/platform/protection.ts');
  const requester = { uid: 'requester', org: 'selmo-test', role: 'Owner', audience: 'operator', name: 'Verification' };
  const approver = { ...requester, uid: 'independent-approver' };
  const { updateRecord, records } = await import('../src/platform/repository.ts');
  await updateRecord(requester,id,'config','replay','configure',true,'verification_replay_opt_in',()=>({enabled:true,retentionDays:1,explainedToCustomer:true}));
  start(process.cwd(), process.execPath, ['node_modules/next/dist/bin/next', 'start', '--hostname','127.0.0.1','--port','3370'], env);
  start(process.cwd(), process.execPath, ['scripts/worker.ts'], env);
  await waitFor(async () => (await fetch(monitor+'/login')).ok);
  start(target, process.env.SEQMO_SELMO_NODE ?? process.execPath, ['node_modules/next/dist/bin/next','start','--hostname','127.0.0.1','--port','3371'], { ...configuration,
    NODE_OPTIONS: process.env.SEQMO_SELMO_NODE_OPTIONS ?? configuration.NODE_OPTIONS ?? '', SEQMO_ENDPOINT: monitor, SEQMO_PROJECT_ID: id, SEQMO_INGEST_KEY: key, SEQMO_ORGANIZATION_ID: ids.organization, SEQMO_ACTOR_SECRET: actorSecret, SEQMO_ENVIRONMENT: 'development', SEQMO_PROTECTION_ENABLED: 'false', SEQMO_REPLAY_ENABLED: 'false', SEQMO_PROTECTION_ORGANIZATIONS: ids.organization, SEQMO_REPLAY_ORGANIZATIONS: ids.organization, SEQMO_APPLICATION_ORIGIN: business, SEQMO_TRUSTED_IP_HEADER: 'x-seqmo-test-proxy-ip',
  });
  await waitFor(async () => (await fetch(business+'/login')).ok);
  const signed = await fetch(`https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${encodeURIComponent(configuration.NEXT_PUBLIC_FIREBASE_API_KEY)}`, { method:'POST', headers:{'content-type':'application/json'},body:JSON.stringify({email,password,returnSecureToken:true}) });
  assert.equal(signed.status,200);
  const session = await fetch(business+'/api/auth/session',{method:'POST',headers:{origin:business,'content-type':'application/json'},body:JSON.stringify({idToken:(await signed.json()).idToken})});
  assert.equal(session.status,200); const cookie=session.headers.get('set-cookie').split(';')[0];
  const request = (path, options = {}) => fetch(business+path,{...options,headers:{cookie,'x-seqmo-test-proxy-ip':'192.0.2.123',...options.headers}});
  assert.equal((await request('/api/customers/export')).status,200); checks.push('authenticated real CSV export');
  const browserConfiguration=await request('/api/monitoring/relay');
  assert.equal(browserConfiguration.status,200); assert.equal((await browserConfiguration.json()).replay,true);
  const timestamp=Date.now();
  const recorded=await request('/api/monitoring/relay',{method:'POST',headers:{origin:business,'content-type':'application/json'},body:JSON.stringify({event:'browser_error',sessionId:'untrusted-client-session',replay:[{type:2,timestamp,data:{node:{type:0,id:1,childNodes:[{type:2,id:2,tagName:'input',attributes:{value:'private-verification-value'},childNodes:[]}]},initialOffset:{top:0,left:0}}}]})});
  assert.equal(recorded.status,202);
  const replays=await records(requester,id,'replays',true);
  assert.equal(replays.length,1);
  assert.equal(replays[0].sessionId,createHmac('sha256',actorSecret).update(ids.organization+'\0'+decodeURIComponent(cookie.slice(cookie.indexOf('=')+1))).digest('hex'));
  const {readReplay}=await import('../src/platform/replay.ts');
  assert.doesNotMatch(JSON.stringify(await readReplay(requester,id,replays[0].id)),/private-verification-value/);
  checks.push('authenticated replay opt-in, masking, server-session correlation and audited read');

  async function cycle(action,target,path,blocked, options = {}, restored = 200) {
    const command=await requestProtection(requester,id,{action,target,reason:'Isolated real-application verification',expiresInMinutes:5});
    await assert.rejects(()=>transitionProtection(requester,id,command.id,'approve','Cannot self-approve'),/independent_approval_required/);
    await transitionProtection(approver,id,command.id,'approve','Independent test approver');
    await waitFor(async()=>(await request(path, options)).status===blocked);
    await transitionProtection(approver,id,command.id,'release','Verification complete');
    await waitFor(async()=>(await request(path, options)).status===restored);
    checks.push(action+' applied and released on actual selmo route');
  }
  await cycle('export_disable','all','/api/customers/export',403);
  await cycle('api_restrict','/api/products/options','/api/products/options',403);
  await cycle('operation_disable','export','/api/customers/export',403);
  await cycle('read_only','all','/api/activities/verification/audio-upload',403,{method:'POST',headers:{'content-type':'application/json'},body:'{}'},400);
  await cycle('ip_restrict','192.0.2.123','/api/customers/export',401);
  const sign = value=>createHmac('sha256',actorSecret).update(ids.organization+'\0'+value).digest('hex');
  await cycle('account_suspend',sign(firebaseUid),'/api/customers/export',401);
  await cycle('session_revoke',sign(decodeURIComponent(cookie.slice(cookie.indexOf('=')+1))),'/api/customers/export',401);
  await waitFor(()=>Number(store().prepare("SELECT count(*) n FROM events WHERE project=? AND action='login_success'").get(id).n)>0);
  assert.equal(Number(store().prepare('SELECT count(*) n FROM events WHERE project<>?').get(id).n),0);
  checks.push('authenticated login event arrived through SDK; no cross-project records');
  await mkdir('output/verification',{recursive:true});
  await writeFile('output/verification/selmo-integration.json',JSON.stringify({passed:true,checks,finishedAt:new Date().toISOString(),fixture:'isolated temporary organization and user; no existing customer rows changed'},null,2));
  console.log(JSON.stringify({passed:true,checks}));
} finally {
  for(const child of children) child.kill('SIGTERM');
  await sleep(500);
  if(firebaseUid) await auth.deleteUser(firebaseUid);
  let cleanupFailed=false;
  for(const [table,column,value] of [['app_user_departments','app_user_id',ids.user],['app_users','id',ids.user],['employees','id',ids.employee],['departments','id',ids.department],['organizations','id',ids.organization]]) { const result=await db.from(table).delete().eq(column,value); if(result.error) { cleanupFailed=true; console.error('Temporary fixture cleanup failed: '+table); } }
  await rm(temporary,{recursive:true,force:true});
  if(cleanupFailed) throw new Error('Temporary fixture cleanup incomplete; inspect the verification records.');
}
