#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { engineerContext } from '../backend/src/services/context-engine.js';

const args=process.argv.slice(2);
const option=name=>args[args.indexOf('--'+name)+1];
if(args.includes('--help')||!args.includes('--task')||!args.includes('--source')){
  console.log('Usage: node cli/contextodian.mjs --task "Summarize retries" --source path.txt [--max-tokens 500]');
  process.exit(args.includes('--help')?0:1);
}
try{
  const path=option('source'),task=option('task');
  const maxTokens=args.includes('--max-tokens')?Number(option('max-tokens')):500;
  if(!path||!task)throw Error('Task and source are required');
  const data=readFileSync(path,'utf8');
  console.log(JSON.stringify(engineerContext({task,sources:[{id:path,text:data}],maxTokens}),null,2));
}catch(e){console.error('Contextodian:',e.message);process.exit(1);}
