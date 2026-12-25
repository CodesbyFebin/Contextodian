import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import express from 'express';
import { startTelemetry, traceRequests } from '../src/telemetry.js';
const listen = server => new Promise(resolve=>server.listen(0,'127.0.0.1',()=>resolve(server.address().port)));
const close = server => new Promise(resolve=>server.close(resolve));
test('actual OTLP exporter sends route template and status without credentials or request identifiers',async()=>{
  let payload;
  const collector=createServer(async(req,res)=>{
    const parts=[];for await(const part of req)parts.push(part);
    payload=Buffer.concat(parts).toString('utf8');res.setHeader('content-type','application/json');res.end('{}');
  });
  const port=await listen(collector);
  process.env.OTEL_TRACES_SAMPLER="always_on";
  const provider=startTelemetry({CONTEXTODIAN_OTLP_TRACES_URL:'http://127.0.0.1:'+port+'/v1/traces'});
  const app=express();app.use(traceRequests);app.get('/test/:id',(_req,res)=>res.json({ok:true}));
  const server=createServer(app);const apiPort=await listen(server);
  try {
    assert.equal((await fetch('http://127.0.0.1:'+apiPort+'/test/private-id?secret=hidden',{headers:{authorization:'Bearer forbidden-secret'}})).status,200);
    await provider.forceFlush();
    assert.match(payload,/\/test\/:id/);
    assert.match(payload,/http.response.status_code/);
    assert.doesNotMatch(payload,/private-id|forbidden-secret|hidden/);
  }finally{await provider.shutdown();await close(server);await close(collector);}
});
