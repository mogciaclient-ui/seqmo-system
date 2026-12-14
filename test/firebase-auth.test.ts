import { test } from "node:test";
import assert from "node:assert/strict";
import { authSources, failedAuthEvent } from "../src/cloud/firebase-auth.ts";
const source={sourceProject:"selmo-production",view:"projects/selmo-production/locations/global/buckets/_Default/views/seqmo-auth",organizationId:"mogcia",projectId:"auth-project",environment:"production"};
const raw={logName:"projects/selmo-production/logs/identitytoolkit.googleapis.com%2Frequests",insertId:"failure-1",timestamp:new Date().toISOString(),jsonPayload:{methodName:"google.cloud.identitytoolkit.v1.AuthenticationService.SignInWithPassword",status:{code:3,message:"INVALID_LOGIN_CREDENTIALS"},request:{email:"private@example.com",password:"never-store"},requestMetadata:{callerIp:"192.0.2.1"}}};
test("auth failures use trusted scope, remain anonymous, and deduplicate across polling",()=>{
 const a=failedAuthEvent(raw,source)!;const b=failedAuthEvent(raw,source,Date.now()+1000)!;
 assert.equal(a.id,b.id);assert.equal(a.organizationId,"mogcia");assert.equal(a.action,"login_failed");assert.equal(a.actorId,undefined);
 assert.equal(a.sessionId,undefined);assert.doesNotMatch(JSON.stringify(a),/private@example|never-store|INVALID_LOGIN/);
 assert.equal(a.ip,"192.0.2.1");
 assert.equal(failedAuthEvent({...raw,jsonPayload:{...raw.jsonPayload,requestMetadata:{callerIp:"untrusted hostname"}}},source)?.ip,undefined);
 assert.equal(failedAuthEvent({...raw,logName:raw.logName.replace("selmo-production","another-project")},source),null);
 assert.equal(failedAuthEvent({...raw,jsonPayload:{...raw.jsonPayload,status:{code:0,message:"OK"}}},source),null);
 assert.equal(failedAuthEvent({...raw,jsonPayload:{...raw.jsonPayload,methodName:"anotherMethod"}},source),null);
 assert.equal(failedAuthEvent({...raw,timestamp:"invalid"},source),null);
});
test("auth sources reject a view from an unrelated project and invalid tenant destinations",()=>{
 assert.equal(authSources(JSON.stringify([source])).length,1);
 assert.throws(()=>authSources(JSON.stringify([{...source,view:source.view.replace("selmo-production","another-project")}])));
 assert.throws(()=>authSources(JSON.stringify([{...source,organizationId:"../other"}])));
});
