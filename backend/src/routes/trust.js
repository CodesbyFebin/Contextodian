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
}
