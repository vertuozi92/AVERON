import type { FastifyInstance, FastifyRequest } from 'fastify';
import { createHash, randomBytes } from 'node:crypto';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';
import { getRolePermissions, permissionKeys } from '../permissions.js';

type AuthUser = { id: string; email: string };
declare module 'fastify' { interface FastifyRequest { authUser?: AuthUser } }
async function requireAuth(request: FastifyRequest, reply: any) {
  const header=request.headers.authorization, token=header?.startsWith('Bearer ')?header.slice(7):'';
  if(!token) return reply.code(401).send({error:'unauthorized'});
  try {
    const {payload}=await jwtVerify(token,config.jwtSecret,{algorithms:['HS256']});
    if(typeof payload.sub!=='string'||typeof payload.email!=='string'||typeof payload.sid!=='string') return reply.code(401).send({error:'unauthorized'});
    const active=await db.query('SELECT 1 FROM refresh_sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.security_hold_at IS NULL',[payload.sid,payload.sub]);
    if(!active.rowCount)return reply.code(401).send({error:'session_revoked'});
    request.authUser={id:payload.sub,email:payload.email};
  } catch { return reply.code(401).send({error:'unauthorized'}); }
}
const paramsSchema=z.object({serverId:z.string().uuid()});
const memberParams=z.object({serverId:z.string().uuid(),userId:z.string().uuid()});
const hashToken=(token:string)=>createHash('sha256').update(token).digest('hex');
const roleRank:Record<string,number>={owner:4,admin:3,moderator:2,member:1};
function cannotModerate(actorRole:string|null,targetRole:string|null){return !targetRole||targetRole==='owner'||(actorRole!=='owner'&&(roleRank[targetRole]??99)>=(roleRank[actorRole??'']??0));}

export async function registerGovernanceRoutes(app:FastifyInstance){
 app.get('/servers/:serverId/members',{preHandler:requireAuth},async(request,reply)=>{
  const p=paramsSchema.safeParse(request.params); if(!p.success)return reply.code(400).send({error:'invalid_server_id'});
  const client=await db.connect();
  try{
   await client.query('BEGIN');
   const server=await client.query('SELECT id FROM community_servers WHERE id=$1 FOR SHARE',[p.data.serverId]);
   if(!server.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'server_not_found'});}
   const member=await client.query('SELECT 1 FROM community_members WHERE server_id=$1 AND user_id=$2 FOR SHARE',[p.data.serverId,request.authUser!.id]);
   if(!member.rowCount){await client.query('ROLLBACK');return reply.code(403).send({error:'membership_required'});}
   const r=await client.query(
    `SELECT m.user_id AS "userId",u.username,u.avatar_url AS "avatarUrl",m.role,m.joined_at AS "joinedAt"
     FROM community_members m JOIN users u ON u.id=m.user_id
     WHERE m.server_id=$1 ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'moderator' THEN 2 ELSE 3 END,u.username_normalized`,
    [p.data.serverId]);
   await client.query('COMMIT');
   return {members:r.rows};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
 });

 app.get('/servers/:serverId/role-permissions',{preHandler:requireAuth},async(request,reply)=>{
  const p=paramsSchema.safeParse(request.params); if(!p.success)return reply.code(400).send({error:'invalid_server_id'});
  const client=await db.connect();
  try{
   await client.query('BEGIN');
   const server=await client.query('SELECT id FROM community_servers WHERE id=$1 FOR SHARE',[p.data.serverId]);
   if(!server.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'server_not_found'});}
   const actor=await client.query('SELECT role FROM community_members WHERE server_id=$1 AND user_id=$2 FOR SHARE',[p.data.serverId,request.authUser!.id]);
   if(!actor.rowCount){await client.query('ROLLBACK');return reply.code(403).send({error:'manage_roles_permission_required'});}
   const policy=await client.query('SELECT permissions FROM community_role_permissions WHERE server_id=$1 AND role=$2',[p.data.serverId,actor.rows[0].role]);
   const allowed=policy.rows[0]?.permissions?.manage_roles??(actor.rows[0].role==='owner'||actor.rows[0].role==='admin');
   if(!allowed){await client.query('ROLLBACK');return reply.code(403).send({error:'manage_roles_permission_required'});}
   const roles=['admin','moderator','member'] as const;
   const permissions:Record<string,unknown>={};
   for(const role of roles) permissions[role]=await getRolePermissions(p.data.serverId,role);
   await client.query('COMMIT');
   return {permissions,keys:permissionKeys};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
 });

 app.patch('/servers/:serverId/role-permissions/:role',{preHandler:requireAuth},async(request,reply)=>{
  const p=z.object({serverId:z.string().uuid(),role:z.enum(['admin','moderator','member'])}).safeParse(request.params);
  const permissionSchema=z.object({
   manage_server:z.boolean(),manage_channels:z.boolean(),manage_roles:z.boolean(),
   create_invite:z.boolean(),kick_members:z.boolean(),ban_members:z.boolean(),moderate_voice:z.boolean(),manage_reports:z.boolean()
  }).strict();
  const b=permissionSchema.safeParse(request.body);
  if(!p.success)return reply.code(400).send({error:'invalid_role'});
  if(!b.success)return reply.code(400).send({error:'invalid_permissions'});
  const client=await db.connect();
  try{
   await client.query('BEGIN');
   const server=await client.query('SELECT owner_id FROM community_servers WHERE id=$1 FOR UPDATE',[p.data.serverId]);
   if(!server.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'server_not_found'});}
   if(server.rows[0].owner_id!==request.authUser!.id){await client.query('ROLLBACK');return reply.code(403).send({error:'owner_only'});}
   await client.query(
    `INSERT INTO community_role_permissions(server_id,role,permissions)
     VALUES($1,$2,$3::jsonb) ON CONFLICT(server_id,role) DO UPDATE
     SET permissions=EXCLUDED.permissions,updated_at=now()`,
    [p.data.serverId,p.data.role,JSON.stringify(b.data)]
   );
   await client.query(
    'INSERT INTO moderation_audit_log(server_id,actor_id,target_user_id,action,details) VALUES($1,$2,$3,$4,$5::jsonb)',
    [p.data.serverId,request.authUser!.id,null,'role_permissions_changed',JSON.stringify({role:p.data.role,permissions:b.data})]
   );
   await client.query('COMMIT');
   return {role:p.data.role,permissions:b.data};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
 });

 app.patch('/servers/:serverId/members/:userId/role',{preHandler:requireAuth},async(request,reply)=>{
  const p=memberParams.safeParse(request.params);
  const b=z.object({role:z.enum(['admin','moderator','member'])}).strict().safeParse(request.body);
  if(!p.success)return reply.code(400).send({error:'invalid_member'});
  if(!b.success)return reply.code(400).send({error:'invalid_role'});
  const client=await db.connect();
  try{
   await client.query('BEGIN');
   const server=await client.query('SELECT owner_id FROM community_servers WHERE id=$1 FOR UPDATE',[p.data.serverId]);
   if(!server.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'server_not_found'});}
   const members=await client.query(
    'SELECT user_id,role FROM community_members WHERE server_id=$1 AND user_id=ANY($2::uuid[]) FOR UPDATE',
    [p.data.serverId,[request.authUser!.id,p.data.userId]]);
   const actorMember=members.rows.find((row)=>row.user_id===request.authUser!.id);
   const target=members.rows.find((row)=>row.user_id===p.data.userId);
   if(!actorMember){await client.query('ROLLBACK');return reply.code(403).send({error:'membership_required'});}
   if(!target){await client.query('ROLLBACK');return reply.code(404).send({error:'member_not_found'});}
   const actorIsOwner=server.rows[0].owner_id===request.authUser!.id;
   if(!actorIsOwner){
    const permissionRow=await client.query(
     'SELECT permissions FROM community_role_permissions WHERE server_id=$1 AND role=$2',
     [p.data.serverId,actorMember.role]);
    const defaults:Record<string,boolean>={manage_roles:actorMember.role==='admin'};
    const permissions=permissionRow.rows[0]?.permissions??{};
    if(!(permissions.manage_roles??defaults.manage_roles)){
     await client.query('ROLLBACK');return reply.code(403).send({error:'manage_permission_required'});
    }
   }
   if(target.role==='owner'){await client.query('ROLLBACK');return reply.code(409).send({error:'cannot_change_owner_role'});}
   if(b.data.role==='admin'&&!actorIsOwner){await client.query('ROLLBACK');return reply.code(403).send({error:'only_owner_can_manage_admins'});}
   if(actorMember.role==='admin'&&target.role==='admin'){await client.query('ROLLBACK');return reply.code(403).send({error:'only_owner_can_manage_admins'});}
   const updated=await client.query(
    'UPDATE community_members SET role=$3 WHERE server_id=$1 AND user_id=$2 RETURNING user_id AS "userId",role',
    [p.data.serverId,p.data.userId,b.data.role]);
   await client.query(
    'INSERT INTO moderation_audit_log(server_id,actor_id,target_user_id,action,details) VALUES($1,$2,$3,$4,$5::jsonb)',
    [p.data.serverId,request.authUser!.id,p.data.userId,'member_role_changed',JSON.stringify({role:b.data.role,previousRole:target.role})]);
   await client.query('COMMIT');
   return {member:updated.rows[0]};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
 });

 app.post('/servers/:serverId/transfer-ownership',{preHandler:requireAuth},async(request,reply)=>{
  const p=paramsSchema.safeParse(request.params);
  const b=z.object({userId:z.string().uuid()}).strict().safeParse(request.body);
  if(!p.success)return reply.code(400).send({error:'invalid_server_id'});
  if(!b.success)return reply.code(400).send({error:'invalid_target_user'});
  const client=await db.connect();
  try{
   await client.query('BEGIN');
   const server=await client.query('SELECT owner_id FROM community_servers WHERE id=$1 FOR UPDATE',[p.data.serverId]);
   if(!server.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'server_not_found'});}
   if(server.rows[0].owner_id!==request.authUser!.id){await client.query('ROLLBACK');return reply.code(403).send({error:'owner_only'});}
   if(b.data.userId===request.authUser!.id){await client.query('ROLLBACK');return reply.code(409).send({error:'already_owner'});}
   const target=await client.query('SELECT role FROM community_members WHERE server_id=$1 AND user_id=$2 FOR UPDATE',[p.data.serverId,b.data.userId]);
   if(!target.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'target_must_be_member'});}
   await client.query("UPDATE community_members SET role='admin' WHERE server_id=$1 AND user_id=$2",[p.data.serverId,request.authUser!.id]);
   await client.query("UPDATE community_members SET role='owner' WHERE server_id=$1 AND user_id=$2",[p.data.serverId,b.data.userId]);
   await client.query('UPDATE community_servers SET owner_id=$2,updated_at=now() WHERE id=$1',[p.data.serverId,b.data.userId]);
   await client.query(
    'INSERT INTO moderation_audit_log(server_id,actor_id,target_user_id,action,details) VALUES($1,$2,$3,$4,$5::jsonb)',
    [p.data.serverId,request.authUser!.id,b.data.userId,'ownership_transferred',JSON.stringify({previousOwnerId:request.authUser!.id})]
   );
   await client.query('COMMIT');
   return {transferred:true,ownerId:b.data.userId};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
 });

 app.post('/servers/:serverId/invites',{preHandler:requireAuth},async(request,reply)=>{
  const p=paramsSchema.safeParse(request.params);
  const b=z.object({expiresInHours:z.number().int().min(1).max(24*30).nullable().default(24*7),maxUses:z.number().int().min(1).max(10000).nullable().default(null)}).strict().safeParse(request.body??{});
  if(!p.success)return reply.code(400).send({error:'invalid_server_id'});
  if(!b.success)return reply.code(400).send({error:'invalid_invite_options'});
  const token=randomBytes(32).toString('base64url'), tokenHash=hashToken(token);
  const expires=b.data.expiresInHours===null?null:new Date(Date.now()+b.data.expiresInHours*3600000);
  const client=await db.connect();
  try{
   await client.query('BEGIN');
   const server=await client.query('SELECT id FROM community_servers WHERE id=$1 FOR UPDATE',[p.data.serverId]);
   if(!server.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'server_not_found'});}
   const actor=await client.query('SELECT role FROM community_members WHERE server_id=$1 AND user_id=$2 FOR UPDATE',[p.data.serverId,request.authUser!.id]);
   if(!actor.rowCount){await client.query('ROLLBACK');return reply.code(403).send({error:'create_invite_permission_required'});}
   const policy=await client.query('SELECT permissions FROM community_role_permissions WHERE server_id=$1 AND role=$2',[p.data.serverId,actor.rows[0].role]);
   const allowed=policy.rows[0]?.permissions?.create_invite??(actor.rows[0].role==='owner'||actor.rows[0].role==='admin');
   if(!allowed){await client.query('ROLLBACK');return reply.code(403).send({error:'create_invite_permission_required'});}
   const r=await client.query(
    `INSERT INTO community_invites(server_id,token_hash,created_by,max_uses,expires_at)
     VALUES($1,$2,$3,$4,$5) RETURNING id,expires_at AS "expiresAt",max_uses AS "maxUses",created_at AS "createdAt"`,
    [p.data.serverId,tokenHash,request.authUser!.id,b.data.maxUses,expires]);
   await client.query(
    'INSERT INTO moderation_audit_log(server_id,actor_id,target_user_id,action,details) VALUES($1,$2,$3,$4,$5::jsonb)',
    [p.data.serverId,request.authUser!.id,null,'invite_created',JSON.stringify({inviteId:r.rows[0].id,expiresAt:expires,maxUses:b.data.maxUses})]
   );
   await client.query('COMMIT');
   return reply.code(201).send({invite:{...r.rows[0],token}});
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
 });

 app.post('/invites/:token/accept',{preHandler:requireAuth},async(request,reply)=>{
  const p=z.object({token:z.string().min(32).max(128)}).safeParse(request.params);
  if(!p.success)return reply.code(400).send({error:'invalid_invite'});
  const client=await db.connect();
  try{
   await client.query('BEGIN');
   const inviteRef=await client.query('SELECT id,server_id FROM community_invites WHERE token_hash=$1',[hashToken(p.data.token)]);
   if(!inviteRef.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'invite_invalid_or_expired'});}
   const server=await client.query('SELECT id FROM community_servers WHERE id=$1 FOR UPDATE',[inviteRef.rows[0].server_id]);
   if(!server.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'invite_invalid_or_expired'});}
   const found=await client.query(
    `SELECT id,server_id,max_uses,uses,expires_at,revoked_at FROM community_invites
     WHERE id=$1 AND token_hash=$2 FOR UPDATE`,[inviteRef.rows[0].id,hashToken(p.data.token)]);
   const invite=found.rows[0];
   if(!invite||invite.revoked_at|| (invite.expires_at&&new Date(invite.expires_at).getTime()<=Date.now()) || (invite.max_uses!==null&&invite.uses>=invite.max_uses)){
    await client.query('ROLLBACK');return reply.code(404).send({error:'invite_invalid_or_expired'});
   }
   const banned=await client.query(
    'SELECT 1 FROM community_bans WHERE server_id=$1 AND user_id=$2 AND (expires_at IS NULL OR expires_at>now())',
    [invite.server_id,request.authUser!.id]);
   if(banned.rowCount){await client.query('ROLLBACK');return reply.code(403).send({error:'banned_from_server'});}
   await client.query("INSERT INTO community_members(server_id,user_id,role) VALUES($1,$2,'member') ON CONFLICT DO NOTHING",[invite.server_id,request.authUser!.id]);
   await client.query('UPDATE community_invites SET uses=uses+1 WHERE id=$1',[invite.id]);
   await client.query('COMMIT');
   return {joined:true,serverId:invite.server_id};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
 });

 app.post('/servers/:serverId/members/:userId/kick',{preHandler:requireAuth},async(request,reply)=>{
  const p=memberParams.safeParse(request.params);if(!p.success)return reply.code(400).send({error:'invalid_member'});
  const client=await db.connect();
  try{
   await client.query('BEGIN');
   const server=await client.query('SELECT id FROM community_servers WHERE id=$1 FOR UPDATE',[p.data.serverId]);
   if(!server.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'server_not_found'});}
   const members=await client.query(
    'SELECT user_id,role FROM community_members WHERE server_id=$1 AND user_id=ANY($2::uuid[]) FOR UPDATE',
    [p.data.serverId,[request.authUser!.id,p.data.userId]]);
   const actor=members.rows.find((row)=>row.user_id===request.authUser!.id);
   const target=members.rows.find((row)=>row.user_id===p.data.userId);
   if(!actor){await client.query('ROLLBACK');return reply.code(403).send({error:'kick_permission_required'});}
   if(!target){await client.query('ROLLBACK');return reply.code(404).send({error:'member_not_found'});}
   const policy=await client.query('SELECT permissions FROM community_role_permissions WHERE server_id=$1 AND role=$2',[p.data.serverId,actor.role]);
   const allowed=policy.rows[0]?.permissions?.kick_members??(actor.role==='owner'||actor.role==='admin'||actor.role==='moderator');
   if(!allowed){await client.query('ROLLBACK');return reply.code(403).send({error:'kick_permission_required'});}
   if(p.data.userId===request.authUser!.id||cannotModerate(actor.role,target.role)){
    await client.query('ROLLBACK');return reply.code(403).send({error:'insufficient_role'});
   }
   await client.query('DELETE FROM community_members WHERE server_id=$1 AND user_id=$2',[p.data.serverId,p.data.userId]);
   await client.query(
    'INSERT INTO moderation_audit_log(server_id,actor_id,target_user_id,action,details) VALUES($1,$2,$3,$4,$5::jsonb)',
    [p.data.serverId,request.authUser!.id,p.data.userId,'member_kicked','{}']);
   await client.query('COMMIT');
   return {kicked:true};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
 });

 app.post('/servers/:serverId/members/:userId/ban',{preHandler:requireAuth},async(request,reply)=>{
  const p=memberParams.safeParse(request.params);
  const b=z.object({reason:z.string().trim().max(500).default(''),durationHours:z.number().int().min(1).max(24*365).nullable().default(null)}).strict().safeParse(request.body??{});
  if(!p.success)return reply.code(400).send({error:'invalid_member'});
  if(!b.success)return reply.code(400).send({error:'invalid_ban'});
  const expires=b.data.durationHours===null?null:new Date(Date.now()+b.data.durationHours*3600000);
  const client=await db.connect();
  try{
   await client.query('BEGIN');
   const server=await client.query('SELECT id FROM community_servers WHERE id=$1 FOR UPDATE',[p.data.serverId]);
   if(!server.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'server_not_found'});}
   const members=await client.query(
    'SELECT user_id,role FROM community_members WHERE server_id=$1 AND user_id=ANY($2::uuid[]) FOR UPDATE',
    [p.data.serverId,[request.authUser!.id,p.data.userId]]);
   const actor=members.rows.find((row)=>row.user_id===request.authUser!.id);
   const target=members.rows.find((row)=>row.user_id===p.data.userId);
   if(!actor){await client.query('ROLLBACK');return reply.code(403).send({error:'ban_permission_required'});}
   if(!target){await client.query('ROLLBACK');return reply.code(404).send({error:'member_not_found'});}
   const policy=await client.query('SELECT permissions FROM community_role_permissions WHERE server_id=$1 AND role=$2',[p.data.serverId,actor.role]);
   const allowed=policy.rows[0]?.permissions?.ban_members??(actor.role==='owner'||actor.role==='admin'||actor.role==='moderator');
   if(!allowed){await client.query('ROLLBACK');return reply.code(403).send({error:'ban_permission_required'});}
   if(p.data.userId===request.authUser!.id||cannotModerate(actor.role,target.role)){
    await client.query('ROLLBACK');return reply.code(403).send({error:'insufficient_role'});
   }
   await client.query(
    `INSERT INTO community_bans(server_id,user_id,reason,banned_by,expires_at)
     VALUES($1,$2,$3,$4,$5) ON CONFLICT(server_id,user_id) DO UPDATE SET
     reason=EXCLUDED.reason,banned_by=EXCLUDED.banned_by,expires_at=EXCLUDED.expires_at,created_at=now()`,
    [p.data.serverId,p.data.userId,b.data.reason,request.authUser!.id,expires]);
   await client.query('DELETE FROM community_members WHERE server_id=$1 AND user_id=$2',[p.data.serverId,p.data.userId]);
   await client.query(
    'INSERT INTO moderation_audit_log(server_id,actor_id,target_user_id,action,details) VALUES($1,$2,$3,$4,$5::jsonb)',
    [p.data.serverId,request.authUser!.id,p.data.userId,'member_banned',JSON.stringify({reason:b.data.reason,expiresAt:expires})]);
   await client.query('COMMIT');
   return {banned:true,expiresAt:expires};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
 });

 app.delete('/servers/:serverId/bans/:userId',{preHandler:requireAuth},async(request,reply)=>{
  const p=memberParams.safeParse(request.params);if(!p.success)return reply.code(400).send({error:'invalid_member'});
  const client=await db.connect();
  try{
   await client.query('BEGIN');
   const server=await client.query('SELECT id FROM community_servers WHERE id=$1 FOR UPDATE',[p.data.serverId]);
   if(!server.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'server_not_found'});}
   const actor=await client.query('SELECT role FROM community_members WHERE server_id=$1 AND user_id=$2 FOR UPDATE',[p.data.serverId,request.authUser!.id]);
   if(!actor.rowCount){await client.query('ROLLBACK');return reply.code(403).send({error:'ban_permission_required'});}
   const policy=await client.query('SELECT permissions FROM community_role_permissions WHERE server_id=$1 AND role=$2',[p.data.serverId,actor.rows[0].role]);
   const allowed=policy.rows[0]?.permissions?.ban_members??(actor.rows[0].role==='owner'||actor.rows[0].role==='admin'||actor.rows[0].role==='moderator');
   if(!allowed){await client.query('ROLLBACK');return reply.code(403).send({error:'ban_permission_required'});}
   const r=await client.query('DELETE FROM community_bans WHERE server_id=$1 AND user_id=$2 RETURNING user_id',[p.data.serverId,p.data.userId]);
   if(!r.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'ban_not_found'});}
   await client.query(
    'INSERT INTO moderation_audit_log(server_id,actor_id,target_user_id,action,details) VALUES($1,$2,$3,$4,$5::jsonb)',
    [p.data.serverId,request.authUser!.id,p.data.userId,'member_unbanned','{}']
   );
   await client.query('COMMIT');
   return {unbanned:true};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
 });

 app.get('/servers/:serverId/bans',{preHandler:requireAuth},async(request,reply)=>{
  const p=paramsSchema.safeParse(request.params);if(!p.success)return reply.code(400).send({error:'invalid_server_id'});
  const client=await db.connect();
  try{
   await client.query('BEGIN');
   const server=await client.query('SELECT id FROM community_servers WHERE id=$1 FOR SHARE',[p.data.serverId]);
   if(!server.rowCount){await client.query('ROLLBACK');return reply.code(404).send({error:'server_not_found'});}
   const actor=await client.query('SELECT role FROM community_members WHERE server_id=$1 AND user_id=$2 FOR SHARE',[p.data.serverId,request.authUser!.id]);
   if(!actor.rowCount){await client.query('ROLLBACK');return reply.code(403).send({error:'ban_permission_required'});}
   const policy=await client.query('SELECT permissions FROM community_role_permissions WHERE server_id=$1 AND role=$2',[p.data.serverId,actor.rows[0].role]);
   const allowed=policy.rows[0]?.permissions?.ban_members??(actor.rows[0].role==='owner'||actor.rows[0].role==='admin'||actor.rows[0].role==='moderator');
   if(!allowed){await client.query('ROLLBACK');return reply.code(403).send({error:'ban_permission_required'});}
   const r=await client.query(
    `SELECT b.user_id AS "userId",u.username,b.reason,b.banned_by AS "bannedBy",
     b.expires_at AS "expiresAt",b.created_at AS "createdAt"
     FROM community_bans b JOIN users u ON u.id=b.user_id
     WHERE b.server_id=$1 AND (b.expires_at IS NULL OR b.expires_at>now()) ORDER BY b.created_at DESC`,
    [p.data.serverId]);
   await client.query('COMMIT');
   return {bans:r.rows};
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
 });
}
