import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport, getDefaultEnvironment } from '@modelcontextprotocol/client/stdio';
const client=new Client({name:'contextodian-mcp-smoke',version:'0.2.0'});
try {
  await client.connect(new StdioClientTransport({command:'node',args:['src/index.mjs'],
    env:{...getDefaultEnvironment(),CONTEXTODIAN_API_KEY:'unused-test-key-12345678901234'}}));
  const {tools}=await client.listTools();
  assert.deepEqual(tools.map(x=>x.name).sort(),[
    'contextodian_admit_signed_intent','contextodian_engineer_unverified',
    'contextodian_execute_admitted','contextodian_execute_model','contextodian_list_sources',
    'contextodian_verify_receipt'
  ]);
  const invalid=await client.callTool({name:'contextodian_verify_receipt',
    arguments:{intent_id:'not-a-uuid'}});
  assert.equal(invalid.isError,true);
  console.error('Contextodian MCP stdio smoke: passed');
}finally{await client.close();}
