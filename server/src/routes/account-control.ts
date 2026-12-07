import type { FastifyInstance, FastifyRequest } from 'fastify';
import { createHash, createDecipheriv, createHmac, timingSafeEqual } from 'node:crypto';
import argon2 from 'argon2';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';
type AuthUser = { id: string; email: string; sessionId: string };
declare module 'fastify' { interface FastifyRequest { accountControlUser?: AuthUser } }
const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function decryptSecret(value:string) {
  const [iv,tag,data]=value.split('.');
  if(!iv||!tag||!data) throw new Error('Invalid encrypted secret');
  const key=createHash('sha256').update(config.jwtSecret).digest();
  const decipher=createDecipheriv('aes-256-gcm',key,Buffer.from(iv,'base64url'));
  decipher.setAuthTag(Buffer.from(tag,'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(data,'base64url')),decipher.final()]).toString('utf8');
}
function verifyTotp(secret:string,code:string) {
  if(!/^\d{6}$/.test(code)) return false;
  let bits=0,value=0; const bytes:number[]=[];
  for(const char of secret.replace(/=+$/g,'').toUpperCase()) {
    const n=alphabet.indexOf(char); if(n<0) return false;
    value=(value<<5)|n; bits+=5;
    if(bits>=8){bytes.push((value >>> (bits-8))&255);bits-=8;}
  }
  const key=Buffer.from(bytes);
  for(const drift of [-1,0,1]) {
    const msg=Buffer.alloc(8);msg.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)+drift));
    const digest=createHmac('sha1',key).update(msg).digest(),offset=digest[digest.length-1]!&15;
    const bin=((digest[offset]!&127)<<24)|((digest[offset+1]!&255)<<16)|((digest[offset+2]!&255)<<8)|(digest[offset+3]!&255);
    const expected=Buffer.from(String(bin%1000000).padStart(6,'0')), supplied=Buffer.from(code);
    if(expected.length===supplied.length&&timingSafeEqual(expected,supplied)) return true;
  }
  return false;
}
async function authenticate(request:FastifyRequest,reply:any) {
  const header=request.headers.authorization,token=header?.startsWith('Bearer ')?header.slice(7):'';
  if(!token) return reply.code(401).send({error:'unauthorized'});
  try {
    const {payload}=await jwtVerify(token,config.jwtSecret,{algorithms:['HS256']});
    if(typeof payload.sub!=='string'||typeof payload.email!=='string'||typeof payload.sid!=='string') return reply.code(401).send({error:'unauthorized'});
    const active=await db.query('SELECT 1 FROM refresh_sessions WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>now()',[payload.sid,payload.sub]);
    if(!active.rowCount) return reply.code(401).send({error:'session_revoked'});
    request.accountControlUser={id:payload.sub,email:payload.email,sessionId:payload.sid};
  } catch { return reply.code(401).send({error:'unauthorized'}); }
}
export async function registerAccountControlRoutes(app:FastifyInstance) {
  app.post('/sessions/revoke-all',{preHandler:authenticate,config:{rateLimit:{max:3,timeWindow:'15 minutes'}}},async(request,reply)=>{
    const parsed=z.object({password:z.string().min(1).max(128),code:z.string().max(32).optional()}).safeParse(request.body);
    if(!parsed.success) return reply.code(400).send({error:'invalid_input'});
    const userId=request.accountControlUser!.id;
    const found=await db.query<{password_hash:string;two_factor_enabled:boolean;two_factor_secret:string|null}>('SELECT password_hash,two_factor_enabled,two_factor_secret FROM users WHERE id=$1',[userId]);
    const user=found.rows[0];
    if(!user||!(await argon2.verify(user.password_hash,parsed.data.password))) return reply.code(401).send({error:'invalid_credentials'});
    if(user.two_factor_enabled) {
      let valid=false;
      try { valid=!!parsed.data.code&&!!user.two_factor_secret&&verifyTotp(decryptSecret(user.two_factor_secret),parsed.data.code); } catch { valid=false; }
      if(!valid) return reply.code(401).send({error:'invalid_two_factor_code'});
    }
    const client=await db.connect();
    try {
      await client.query('BEGIN');
      const revoked=await client.query('UPDATE refresh_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL',[userId]);
      await client.query("INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,'sessions_revoked_all',$2,$3,$4::jsonb)",[userId,request.ip,(request.headers['user-agent']||'').slice(0,500),JSON.stringify({revokedCount:revoked.rowCount??0})]);
      await client.query('DELETE FROM two_factor_login_challenges WHERE user_id=$1',[userId]);
      await client.query('COMMIT');
      return {revoked:revoked.rowCount??0,currentSessionRevoked:true};
    } catch(error) { await client.query('ROLLBACK');throw error; }
    finally { client.release(); }
  });
}