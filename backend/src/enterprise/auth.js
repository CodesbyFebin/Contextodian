import { createHmac, timingSafeEqual } from 'node:crypto';
export function verifyIdentity(token, secret, now = Math.floor(Date.now()/1000)) {
  if (typeof secret !== 'string' || Buffer.byteLength(secret)<32) throw Error('Enterprise JWT secret must be at least 32 bytes');
  if(typeof token !== 'string' || token.length>8192) throw Error('Invalid token');
  const parts=token.split('.');
  if(parts.length!==3 || parts.some(p=>! /^[A-Za-z0-9_-]+$/.test(p))) throw Error('Invalid token');
  const [h,p,s]=parts;
  const header=JSON.parse(Buffer.from(h,'base64url'));
  if(header.alg!=='HS256') throw Error('Invalid algorithm');
  const expected=createHmac('sha256',secret).update(h+'.'+p).digest();
  const actual=Buffer.from(s,'base64url');
  if(actual.length!==expected.length || !timingSafeEqual(actual,expected)) throw Error('Invalid signature');
  const c=JSON.parse(Buffer.from(p,'base64url'));
  if(c.iss!=='contextodian' || c.aud!=='contextodian-enterprise' || !Number.isSafeInteger(c.exp) || c.exp<=now || (c.nbf!==undefined && (!Number.isSafeInteger(c.nbf)||c.nbf>now)) || typeof c.sub!=='string' || !c.sub || typeof c.workspace_id!=='string' || !c.workspace_id) throw Error('Invalid claims');
  return {subject:c.sub,workspace:c.workspace_id};
}
export function identityMiddleware(secret) {
  if(typeof secret!=='string'||Buffer.byteLength(secret)<32) throw Error('Enterprise JWT secret required');
  return (req,res,next)=>{
    try { const h=req.get('authorization')||''; if(!h.startsWith('Bearer ')) throw Error('Missing bearer'); req.identity=verifyIdentity(h.slice(7),secret); }
    catch {return res.status(401).json({error:'Unauthorized'});}
    next();
  };
}
