import type { FastifyInstance, FastifyRequest } from 'fastify';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';
import { withPlatformAdminTransaction } from '../platform-admin-transaction.js';

type AuthUser = { id: string; email: string };
declare module 'fastify' { interface FastifyRequest { authUser?: AuthUser } }
async function requireAuth(request: FastifyRequest, reply: any) {
  const header=request.headers.authorization, token=header?.startsWith('Bearer ')?header.slice(7):'';
  if(!token)return reply.code(401).send({error:'unauthorized'});
  try {
    const {payload}=await jwtVerify(token,config.jwtSecret,{algorithms:['HS256']});
    if(typeof payload.sub!=='string'||typeof payload.email!=='string'||typeof payload.sid!=='string')return reply.code(401).send({error:'unauthorized'});
    const active=await db.query('SELECT 1 FROM refresh_sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.security_hold_at IS NULL',[payload.sid,payload.sub]);
    if(!active.rowCount)return reply.code(401).send({error:'session_revoked'});
    request.authUser={id:payload.sub,email:payload.email};
  } catch { return reply.code(401).send({error:'unauthorized'}); }
}
async function isPlatformAdmin(userId:string) {
  const result=await db.query('SELECT is_platform_admin FROM users WHERE id=$1',[userId]);
  return Boolean(result.rows[0]?.is_platform_admin);
}

export async function registerModerationAppealRoutes(app:FastifyInstance) {
  app.get('/me/restrictions',{preHandler:requireAuth},async(request)=>{
    const result=await db.query(`SELECT r.id,r.restriction_type AS "type",r.reason,r.starts_at AS "startsAt",r.expires_at AS "expiresAt",r.revoked_at AS "revokedAt",a.id AS "appealId",a.status AS "appealStatus",a.reason AS "appealReason",a.decision_note AS "appealDecisionNote" FROM account_moderation_restrictions r LEFT JOIN moderation_appeals a ON a.restriction_id=r.id WHERE r.user_id=$1 ORDER BY r.created_at DESC LIMIT 50`,[request.authUser!.id]);
    return {restrictions:result.rows};
  });

  app.post('/me/restrictions/:restrictionId/appeal',{preHandler:requireAuth},async(request,reply)=>{
    const p=z.object({restrictionId:z.string().uuid()}).safeParse(request.params);
    const b=z.object({reason:z.string().trim().min(30).max(2000)}).strict().safeParse(request.body);
    if(!p.success||!b.success)return reply.code(400).send({error:'invalid_appeal'});
    const restriction=await db.query('SELECT id FROM account_moderation_restrictions WHERE id=$1 AND user_id=$2',[p.data.restrictionId,request.authUser!.id]);
    if(!restriction.rowCount)return reply.code(404).send({error:'restriction_not_found'});
    try {
      const inserted=await db.query(`INSERT INTO moderation_appeals(restriction_id,appellant_id,reason) VALUES($1,$2,$3) RETURNING id,status,created_at AS "createdAt"`,[p.data.restrictionId,request.authUser!.id,b.data.reason]);
      return reply.code(201).send({appeal:inserted.rows[0]});
    } catch(error) {
      if((error as {code?:string}).code==='23505')return reply.code(409).send({error:'appeal_already_submitted'});
      throw error;
    }
  });

  app.get('/admin/restrictions',{preHandler:requireAuth},async(request,reply)=>{
    const q=z.object({status:z.enum(['active','all']).default('active'),limit:z.coerce.number().int().min(1).max(100).default(50)}).safeParse(request.query);
    if(!q.success)return reply.code(400).send({error:'invalid_restriction_query'});
    const outcome=await withPlatformAdminTransaction(request.authUser!.id,client=>client.query(`SELECT r.id,r.user_id AS "userId",u.username,r.restriction_type AS "type",r.reason,r.starts_at AS "startsAt",r.expires_at AS "expiresAt",r.revoked_at AS "revokedAt",r.created_at AS "createdAt" FROM account_moderation_restrictions r JOIN users u ON u.id=r.user_id WHERE ($1::text='all' OR (r.revoked_at IS NULL AND r.expires_at>now())) ORDER BY r.created_at DESC LIMIT $2`,[q.data.status,q.data.limit]));
    if(!outcome.authorized)return reply.code(403).send({error:'platform_admin_required'});
    return {restrictions:outcome.value.rows};
  });

  app.post('/admin/users/:userId/restrictions',{preHandler:requireAuth},async(request,reply)=>{
    const p=z.object({userId:z.string().uuid()}).safeParse(request.params);
    const b=z.object({type:z.literal('messaging'),reason:z.string().trim().min(5).max(500),durationHours:z.number().int().min(1).max(720)}).strict().safeParse(request.body);
    if(!p.success||!b.success)return reply.code(400).send({error:'invalid_restriction'});
    if(p.data.userId===request.authUser!.id)return reply.code(400).send({error:'cannot_restrict_self'});
    const outcome=await withPlatformAdminTransaction(request.authUser!.id,async client=>{
      const target=await client.query('SELECT id FROM users WHERE id=$1',[p.data.userId]);
      if(!target.rowCount)return null;
      const result=await client.query(`INSERT INTO account_moderation_restrictions(user_id,restriction_type,reason,created_by,expires_at) VALUES($1,$2,$3,$4,now()+($5::int*interval '1 hour')) RETURNING id,user_id AS "userId",restriction_type AS "type",reason,starts_at AS "startsAt",expires_at AS "expiresAt"`,[p.data.userId,b.data.type,b.data.reason,request.authUser!.id,b.data.durationHours]);
      await client.query(`INSERT INTO moderation_audit_log(actor_id,target_user_id,action,details) VALUES($1,$2,'account_restriction_created',$3::jsonb)`,[request.authUser!.id,p.data.userId,JSON.stringify({restrictionId:result.rows[0].id,type:b.data.type,durationHours:b.data.durationHours,reason:b.data.reason})]);
      return result.rows[0];
    });
    if(!outcome.authorized)return reply.code(403).send({error:'platform_admin_required'});
    if(!outcome.value)return reply.code(404).send({error:'user_not_found'});
    return reply.code(201).send({restriction:outcome.value});
  });

  app.patch('/admin/restrictions/:restrictionId/revoke',{preHandler:requireAuth},async(request,reply)=>{
    const p=z.object({restrictionId:z.string().uuid()}).safeParse(request.params);
    const b=z.object({note:z.string().trim().max(500).default('')}).strict().safeParse(request.body??{});
    if(!p.success||!b.success)return reply.code(400).send({error:'invalid_restriction_revoke'});
    const outcome=await withPlatformAdminTransaction(request.authUser!.id,async client=>{
      const result=await client.query(`UPDATE account_moderation_restrictions SET revoked_at=now(),revoked_by=$2,revoke_note=$3 WHERE id=$1 AND revoked_at IS NULL RETURNING id,user_id AS "userId"`,[p.data.restrictionId,request.authUser!.id,b.data.note]);
      if(!result.rowCount)return false;
      await client.query(`INSERT INTO moderation_audit_log(actor_id,target_user_id,action,details) VALUES($1,$2,'account_restriction_revoked',$3::jsonb)`,[request.authUser!.id,result.rows[0].userId,JSON.stringify({restrictionId:p.data.restrictionId,note:b.data.note})]);
      return true;
    });
    if(!outcome.authorized)return reply.code(403).send({error:'platform_admin_required'});
    if(!outcome.value)return reply.code(404).send({error:'active_restriction_not_found'});
    return {revoked:true};
  });

  app.get('/admin/appeals',{preHandler:requireAuth},async(request,reply)=>{
    const q=z.object({status:z.enum(['pending','reviewing','accepted','rejected']).optional(),limit:z.coerce.number().int().min(1).max(100).default(50)}).safeParse(request.query);
    if(!q.success)return reply.code(400).send({error:'invalid_appeal_query'});
    const outcome=await withPlatformAdminTransaction(request.authUser!.id,client=>client.query(`SELECT a.id,a.restriction_id AS "restrictionId",a.appellant_id AS "appellantId",u.username,a.reason,a.status,a.decision_note AS "decisionNote",a.created_at AS "createdAt",r.reason AS "restrictionReason",r.expires_at AS "restrictionExpiresAt" FROM moderation_appeals a JOIN users u ON u.id=a.appellant_id JOIN account_moderation_restrictions r ON r.id=a.restriction_id WHERE ($1::text IS NULL OR a.status=$1) ORDER BY CASE a.status WHEN 'pending' THEN 0 WHEN 'reviewing' THEN 1 ELSE 2 END,a.created_at ASC LIMIT $2`,[q.data.status??null,q.data.limit]));
    if(!outcome.authorized)return reply.code(403).send({error:'platform_admin_required'});
    return {appeals:outcome.value.rows};
  });

  app.patch('/admin/appeals/:appealId',{preHandler:requireAuth},async(request,reply)=>{
    const p=z.object({appealId:z.string().uuid()}).safeParse(request.params);
    const b=z.object({status:z.enum(['reviewing','accepted','rejected']),decisionNote:z.string().trim().max(1000).default('')}).strict().safeParse(request.body);
    if(!p.success||!b.success)return reply.code(400).send({error:'invalid_appeal_decision'});
    const client=await db.connect();
    try {
      await client.query('BEGIN');
      const actor=await client.query('SELECT is_platform_admin FROM users WHERE id=$1 FOR UPDATE',[request.authUser!.id]);
      if(!actor.rows[0]?.is_platform_admin){await client.query('ROLLBACK');return reply.code(403).send({error:'platform_admin_required'});}
      const appeal=await client.query(`SELECT a.id,a.restriction_id AS "restrictionId",a.status,r.user_id AS "targetUserId" FROM moderation_appeals a JOIN account_moderation_restrictions r ON r.id=a.restriction_id WHERE a.id=$1 FOR UPDATE OF a,r`,[p.data.appealId]);
      const row=appeal.rows[0];
      if(!row){await client.query('ROLLBACK');return reply.code(404).send({error:'appeal_not_found'});}
      if(['accepted','rejected'].includes(row.status)){await client.query('ROLLBACK');return reply.code(409).send({error:'appeal_already_decided'});}
      await client.query('UPDATE moderation_appeals SET status=$2,reviewed_by=$3,reviewed_at=now(),decision_note=$4 WHERE id=$1',[p.data.appealId,b.data.status,request.authUser!.id,b.data.decisionNote]);
      if(b.data.status==='accepted')await client.query(`UPDATE account_moderation_restrictions SET revoked_at=COALESCE(revoked_at,now()),revoked_by=$2,revoke_note='Restriction lifted after successful appeal' WHERE id=$1`,[row.restrictionId,request.authUser!.id]);
      await client.query(`INSERT INTO moderation_audit_log(actor_id,target_user_id,action,details) VALUES($1,$2,'moderation_appeal_decided',$3::jsonb)`,[request.authUser!.id,row.targetUserId,JSON.stringify({appealId:p.data.appealId,status:b.data.status,note:b.data.decisionNote})]);
      await client.query('COMMIT');
      return {appeal:{id:p.data.appealId,status:b.data.status,restrictionRevoked:b.data.status==='accepted'}};
    } catch(error) { await client.query('ROLLBACK'); throw error; }
    finally { client.release(); }
  });
}
