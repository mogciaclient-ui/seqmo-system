import {GoogleAuth} from 'google-auth-library';import {writeFile} from 'node:fs/promises';
try {
 const client=await new GoogleAuth({scopes:['https://www.googleapis.com/auth/monitoring.read']}).getClient();
 const get=async path=>(await client.request({url:'https://monitoring.googleapis.com/v3/projects/seqmo-system/'+path})).data;
 const [channels,policies]=await Promise.all([get('notificationChannels'),get('alertPolicies')]);
 const channel=channels.notificationChannels?.find(c=>c.displayName==='seQmo critical platform incidents'&&c.type==='email'&&c.labels?.email_address==='mogcia.client@gmail.com');
 const targets=policies.alertPolicies?.filter(p=>['seQmo dashboard unavailable','seQmo ingestion unavailable','seQmo event processing delayed','seQmo monitoring sweep failed'].includes(p.displayName))??[];
 const result={passed:!!channel&&channel.enabled===true&&channel.verificationStatus!=='UNVERIFIED'&&targets.length===4&&targets.every(p=>p.enabled===true&&p.severity==='CRITICAL'&&p.notificationChannels?.includes(channel.name)),recipient:channel?.labels?.email_address,channelEnabled:channel?.enabled,verificationStatus:channel?.verificationStatus??'not_required',criticalPolicies:targets.map(p=>({name:p.displayName,enabled:p.enabled,severity:p.severity,channelAttached:p.notificationChannels?.includes(channel?.name)})),deliveryTested:false,verifiedAt:new Date().toISOString()};
 await writeFile('output/verification/platform-critical-alerts.json',JSON.stringify(result,null,2)+'\n');console.log(JSON.stringify(result));if(!result.passed)process.exitCode=1;
}catch(e){console.error(JSON.stringify({message:e.message}));process.exitCode=1;}
