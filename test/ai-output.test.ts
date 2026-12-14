import {test} from 'node:test';
import assert from 'node:assert/strict';
import {zodSchema} from 'ai';
import {analysisOutputSchema} from '../src/platform/ai.ts';

test('analysis output sent to strict providers requires every property, including an empty check list', async () => {
  const schema = analysisOutputSchema(new Set(['observed-http']), []);
  const json = await zodSchema(schema).jsonSchema;
  assert.deepEqual([...json.required!].sort(), Object.keys(json.properties!).sort());
  assert.ok(json.required?.includes('additionalChecks'));
  const output = {summary:'HTTPS応答を確認',facts:[{description:'HTTP 200',evidenceIds:['observed-http']}],additionalChecks:[],causeCandidates:[],recommendations:[],unknowns:[],normalDifferences:[],potentialImpact:[]};
  assert.equal(schema.safeParse(output).success,true);
  const {additionalChecks, ...missingList} = output;
  assert.equal(schema.safeParse(missingList).success,false);
  assert.equal(schema.safeParse({...output,additionalChecks:['https_response']}).success,false);
  assert.equal(schema.safeParse({...output,facts:[{description:'unsupported',evidenceIds:['invented-id']}]}).success,false);
});
