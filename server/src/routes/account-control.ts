import type { FastifyInstance, FastifyRequest } from 'fastify';
import { createHash, createDecipheriv, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import argon2 from 'argon2';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { isSafeAttachmentStorageKey } from '../attachment-policy.js';
import { fileURLToPath } from 'node:url';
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
    const active=await db.query('SELECT 1 FROM refresh_sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.security_hold_at IS NULL',[payload.sid,payload.sub]);
    if(!active.rowCount) return reply.code(401).send({error:'session_revoked'});
    request.accountControlUser={id:payload.sub,email:payload.email,sessionId:payload.sid};
  } catch { return reply.code(401).send({error:'unauthorized'}); }
}
export async function registerAccountControlRoutes(app:FastifyInstance) {
  app.post('/security-hold/activate',{preHandler:authenticate,config:{rateLimit:{max:2,timeWindow:'1 hour'}}},async(request,reply)=>{
    const parsed=z.object({password:z.string().min(1).max(128),code:z.string().max(32).optional(),reason:z.enum(['suspicious_login','device_lost','account_compromised']).default('suspicious_login')}).safeParse(request.body);
    if(!parsed.success) return reply.code(400).send({error:'invalid_input'});
    const userId=request.accountControlUser!.id;
    const found=await db.query<{email:string;email_verified_at:Date|null;password_hash:string;two_factor_enabled:boolean;two_factor_secret:string|null}>(
      'SELECT email,email_verified_at,password_hash,two_factor_enabled,two_factor_secret FROM users WHERE id=$1',[userId]
    );
    const user=found.rows[0];
    if(!user||!(await argon2.verify(user.password_hash,parsed.data.password))) return reply.code(401).send({error:'invalid_credentials'});
    if(!user.email_verified_at) return reply.code(409).send({error:'verified_email_required'});
    if(user.two_factor_enabled) {
      let valid=false;
      try { valid=!!parsed.data.code&&!!user.two_factor_secret&&verifyTotp(decryptSecret(user.two_factor_secret),parsed.data.code); } catch { valid=false; }
      if(!valid) return reply.code(401).send({error:'invalid_two_factor_code'});
    }
    const client=await db.connect();
    let revokedCount=0;
    try {
      await client.query('BEGIN');
      // Keep challenge-row locking before the user-row lock, matching the 2FA login flow.
      await client.query('DELETE FROM two_factor_login_challenges WHERE user_id=$1',[userId]);
      const locked=await client.query('SELECT security_hold_at FROM users WHERE id=$1 FOR UPDATE',[userId]);
      if(!locked.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'user_not_found'});}
      if(locked.rows[0].security_hold_at){await client.query('ROLLBACK');return reply.code(409).send({error:'security_hold_already_active'});}
      await client.query('UPDATE users SET security_hold_at=now(),security_hold_reason=$2,updated_at=now() WHERE id=$1',[userId,parsed.data.reason]);
      const revoked=await client.query(`WITH revoked AS (
        UPDATE refresh_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL RETURNING id
      ), removed_devices AS (
        DELETE FROM trusted_devices d USING revoked r WHERE d.session_id=r.id RETURNING d.id
      ) SELECT id FROM revoked`,[userId]);
      revokedCount=revoked.rowCount??0;
      await client.query("INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,'security_hold_activated',$2,$3,$4::jsonb)",[userId,request.ip,(request.headers['user-agent']||'').slice(0,500),JSON.stringify({reason:parsed.data.reason,revokedCount})]);
      await client.query('COMMIT');
    } catch(error) {await client.query('ROLLBACK');throw error;}
    finally {client.release();}
    if(config.RESEND_API_KEY) {
      try {
        const response=await fetch('https://api.resend.com/emails',{method:'POST',headers:{Authorization:'Bearer '+config.RESEND_API_KEY,'Content-Type':'application/json'},body:JSON.stringify({
          from:config.EMAIL_FROM,to:[user.email],subject:'Защита аккаунта AVERON включена',
          html:'<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#20232b"><h2>Аккаунт временно защищён</h2><p>Включён режим повышенной защиты. Все активные сеансы завершены, новые входы и обновление токенов заблокированы.</p><p>Чтобы восстановить доступ, запросите сброс пароля с подтверждённого адреса электронной почты. Если включена 2FA, понадобится код приложения или одноразовый резервный код.</p><p>Если действие выполнили не вы, немедленно защитите почтовый ящик.</p></div>'
        })});
        if(!response.ok) throw new Error('Email provider returned HTTP '+response.status);
      } catch(error) {app.log.warn({err:error},'Security hold notification failed');}
    }
    return {activated:true,revoked:revokedCount,currentSessionRevoked:true};
  });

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
      const revoked=await client.query(`WITH revoked AS (
        UPDATE refresh_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL RETURNING id
      ), removed_devices AS (
        DELETE FROM trusted_devices d USING revoked r WHERE d.session_id=r.id RETURNING d.id
      ) SELECT id FROM revoked`,[userId]);
      await client.query("INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,'sessions_revoked_all',$2,$3,$4::jsonb)",[userId,request.ip,(request.headers['user-agent']||'').slice(0,500),JSON.stringify({revokedCount:revoked.rowCount??0})]);
      await client.query('DELETE FROM two_factor_login_challenges WHERE user_id=$1',[userId]);
      await client.query('COMMIT');
      return {revoked:revoked.rowCount??0,currentSessionRevoked:true};
    } catch(error) { await client.query('ROLLBACK');throw error; }
    finally { client.release(); }
  });

  app.delete('/account',{preHandler:authenticate,config:{rateLimit:{max:2,timeWindow:'1 hour'}}},async(request,reply)=>{
    const parsed=z.object({password:z.string().min(1).max(128),code:z.string().max(32).optional()}).strict().safeParse(request.body);
    if(!parsed.success) return reply.code(400).send({error:'invalid_input'});
    const userId=request.accountControlUser!.id;
    const client=await db.connect();
    let avatarFilename:string|null=null;
    let attachmentStorageKeys:string[]=[];
    try {
      await client.query('BEGIN');
      // Match the 2FA login lock order and serialize against new refresh sessions.
      await client.query('DELETE FROM two_factor_login_challenges WHERE user_id=$1',[userId]);
      const locked=await client.query<{
        password_hash:string;two_factor_enabled:boolean;two_factor_secret:string|null;
        avatar_url:string|null;is_platform_admin:boolean
      }>('SELECT password_hash,two_factor_enabled,two_factor_secret,avatar_url,is_platform_admin FROM users WHERE id=$1 FOR UPDATE',[userId]);
      const account=locked.rows[0];
      if(!account){await client.query('ROLLBACK');return reply.code(404).send({error:'account_not_found'});}
      let passwordValid=false;
      try { passwordValid=await argon2.verify(account.password_hash,parsed.data.password); } catch { passwordValid=false; }
      if(!passwordValid){await client.query('ROLLBACK');return reply.code(401).send({error:'invalid_credentials'});}
      if(account.two_factor_enabled){
        let codeValid=false;
        try { codeValid=!!parsed.data.code&&!!account.two_factor_secret&&verifyTotp(decryptSecret(account.two_factor_secret),parsed.data.code); } catch { codeValid=false; }
        if(!codeValid){await client.query('ROLLBACK');return reply.code(401).send({error:'invalid_two_factor_code'});}
      }
      const owned=await client.query<{id:string}>('SELECT id FROM community_servers WHERE owner_id=$1 FOR UPDATE',[userId]);
      if(owned.rowCount){
        await client.query('ROLLBACK');
        return reply.code(409).send({error:'community_ownership_transfer_required',ownedCommunities:owned.rowCount});
      }
      if(account.is_platform_admin){
        const admins=await client.query<{id:string}>('SELECT id FROM users WHERE is_platform_admin=true FOR UPDATE');
        if((admins.rowCount??0)<=1){
          await client.query('ROLLBACK');
          return reply.code(409).send({error:'last_platform_admin'});
        }
      }
      const ownedAttachments=await client.query<{storage_key:string}>(
        `SELECT storage_key FROM direct_message_attachments WHERE uploader_id=$1 OR recipient_id=$1
         UNION
         SELECT a.storage_key FROM direct_message_attachments a
         JOIN direct_messages m ON m.id=a.message_id
         WHERE m.sender_id=$1 OR m.recipient_id=$1
         UNION
         SELECT storage_key FROM community_message_attachments WHERE uploader_id=$1
         UNION
         SELECT a.storage_key FROM community_message_attachments a
         JOIN community_messages m ON m.id=a.message_id
         WHERE m.sender_id=$1`,
        [userId]
      );
      attachmentStorageKeys=ownedAttachments.rows.map(row=>row.storage_key);
      if(account.avatar_url){
        try {
          const avatarUrl=new URL(account.avatar_url);
          const apiUrl=new URL(config.PUBLIC_API_URL);
                    const avatarPrefix=(apiUrl.pathname.replace(/\/+$/,'')+'/api/avatars/');
          if(avatarUrl.origin===apiUrl.origin&&avatarUrl.pathname.startsWith(avatarPrefix)){
            const filename=decodeURIComponent(avatarUrl.pathname.slice(avatarPrefix.length));
            if(/^[0-9a-f-]{36}\.(jpg|png|webp)$/i.test(filename)) avatarFilename=filename;
          }
        } catch { /* External or malformed avatar URLs are not local files. */ }
      }
      await client.query('DELETE FROM users WHERE id=$1',[userId]);
      await client.query('COMMIT');
    } catch(error) {
      await client.query('ROLLBACK').catch(()=>undefined);
      throw error;
    } finally { client.release(); }
    if(attachmentStorageKeys.length){
      const attachmentDirectory=fileURLToPath(new URL('../../uploads/attachments/',import.meta.url));
      for(const storageKey of attachmentStorageKeys){
        if(!isSafeAttachmentStorageKey(storageKey,attachmentDirectory)){
          app.log.warn({storageKey},'Deleted account attachment cleanup skipped an unsafe storage key');
          continue;
        }
        await unlink(join(attachmentDirectory,storageKey)).catch((error:NodeJS.ErrnoException)=>{
          if(error.code!=='ENOENT') app.log.warn({err:error},'Deleted account attachment cleanup failed');
        });
      }
    }
    if(avatarFilename){
      const avatarDirectory=fileURLToPath(new URL('../../uploads/avatars/',import.meta.url));
      await unlink(join(avatarDirectory,avatarFilename)).catch((error:NodeJS.ErrnoException)=>{
        if(error.code!=='ENOENT') app.log.warn({err:error},'Deleted account avatar cleanup failed');
      });
    }
    return {deleted:true};
  });

}
