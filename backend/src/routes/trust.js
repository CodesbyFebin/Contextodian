import { createTrustEngine } from '../trust/protocol.js';
export function registerTrustRoutes(app,db,save) {
  const engine=createTrustEngine(db,{maxTokens:Number(process.env.CONTEXTODIAN_MAX_TOKENS||4000)});
  const route=fn=>(req,res,next)=>{
    try { const result=fn(req);save();res.json(result); }
    catch(error) { save();next(error); }
  };
  app.get('/v2/agents',route(()=>engine.listAgents()));
  app.post('/v2/agents',route(req=>engine.registerAgent(req.body)));
  app.post('/v2/intents',route(req=>engine.admit(req.body)));
  app.post('/v2/context',route(req=>engine.execute(req.body)));
  app.get('/v2/receipts',route(()=>engine.listProofs()));
  app.get('/v2/receipts/:id/verify',route(req=>engine.verify(req.params.id)));
  app.get('/v2/receipts/:id/export',route(req=>{
    if(process.env.CONTEXTODIAN_ALLOW_PROOF_EXPORT!=='1'){
      const e=Error('Sensitive proof export disabled by configuration');e.status=403;throw e;
    }
    const record=db.intents.find(x=>x.id===req.params.id);
    if(!record){const e=Error('Unknown receipt');e.status=404;throw e;}
    const signer=db.trust_agents.find(x=>x.id===record.intent.agent_id);
    return {protocol:'contextodian/proof-export/v1',
      signer_public_key:signer.public_key,record};
  }));
}
