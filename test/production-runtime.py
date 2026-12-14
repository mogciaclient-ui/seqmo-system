import json,subprocess,uuid,os
from pathlib import Path
suffix=uuid.uuid4().hex[:10]
marker='verification/'+suffix+'.json'
image=os.environ.get('SEQMO_VERIFY_IMAGE') or 'asia-northeast1-docker.pkg.dev/seqmo-system/seqmo/monitor@sha256:f91e89fd848e96e2362f90b1c4f015a87e0b6e545b98842f75584a318b8433c7'
common="""import assert from 'node:assert/strict';import{Storage}from'@google-cloud/storage';import{BigQuery}from'@google-cloud/bigquery';const file=new Storage({projectId:'seqmo-system'}).bucket('seqmo-system-seqmo-replays').file(MARKER);const data=JSON.stringify({synthetic:true});const b=new BigQuery({projectId:'seqmo-system',location:'asia-northeast1'});async function query(){const [r]=await b.query({query:'SELECT COUNT(*) event_count FROM `seqmo-system.seqmo_monitor.security_events` WHERE received_at>=TIMESTAMP_SUB(CURRENT_TIMESTAMP(),INTERVAL 1 DAY)',maximumBytesBilled:'10485760'});assert(Number.isFinite(Number(r[0].event_count)));}""".replace('MARKER',json.dumps(marker))
checks={
'ingestion':"await file.save(data,{resumable:false,contentType:'application/json',metadata:{customTime:new Date(Date.now()+3600000).toISOString()}});await assert.rejects(()=>file.download(),e=>e.code===403);await assert.rejects(()=>file.save(data,{resumable:false}),e=>e.code===403);",
'dashboard':"const [d]=await file.download();assert.equal(d.toString(),data);await assert.rejects(()=>file.save(data,{resumable:false}),e=>e.code===403);await query();",
'worker':"const [d]=await file.download();assert.equal(d.toString(),data);await query();await file.delete();"}
results=[]
def run(args):
 p=subprocess.run(['gcloud',*args,'--project','seqmo-system','--quiet'],capture_output=True,text=True)
 if p.returncode: raise RuntimeError(p.stderr[-2000:])
 return p.stdout
try:
 for role,body in checks.items():
  job='seqmo-verify-'+role+'-'+suffix
  script=common+'try{'+body+'console.log(JSON.stringify({verified:true,role:'+json.dumps(role)+'}));}catch(e){console.error(JSON.stringify({verified:false,code:e.code,message:e.message}));process.exitCode=1;}'
  manifest={'apiVersion':'run.googleapis.com/v1','kind':'Job','metadata':{'name':job,'labels':{'purpose':'seqmo-runtime-verification'}},'spec':{'template':{'spec':{'taskCount':1,'template':{'spec':{'serviceAccountName':'seqmo-monitor-'+role+'@seqmo-system.iam.gserviceaccount.com','maxRetries':0,'timeoutSeconds':'120','containers':[{'image':image,'command':['node'],'args':['--input-type=module','-e',script],'resources':{'limits':{'cpu':'1','memory':'512Mi'}}}]}}}}}}
  path=Path('/private/tmp/'+job+'.json');path.write_text(json.dumps(manifest))
  try:
   run(['run','jobs','replace',str(path),'--region','asia-northeast1'])
   run(['run','jobs','execute',job,'--region','asia-northeast1','--wait'])
   results.append({'role':role,'passed':True})
   print(json.dumps(results[-1]),flush=True)
  finally:
   subprocess.run(['gcloud','run','jobs','delete',job,'--region','asia-northeast1','--project','seqmo-system','--quiet'],capture_output=True,text=True)
   path.unlink(missing_ok=True)
 Path('output/verification').mkdir(parents=True,exist_ok=True)
 Path('output/verification/production-storage.json').write_text(json.dumps({'passed':True,'execution':'temporary Cloud Run Jobs under existing runtime service accounts; no additional IAM grants','checks':results,'syntheticObjectDeleted':True,'temporaryJobsDeleted':True},indent=2))
except Exception as e:
 print(str(e));raise SystemExit(1)
finally:
 subprocess.run(['gcloud','storage','rm','gs://seqmo-system-seqmo-replays/'+marker,'--project','seqmo-system','--quiet'],capture_output=True,text=True)
