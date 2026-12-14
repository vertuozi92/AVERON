import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { PoolClient } from 'pg';
import { jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from '../config.js';
import { db } from '../db.js';
import { withPlatformAdminTransaction } from '../platform-admin-transaction.js';
import { hasPermission } from '../permissions.js';
import { recordRiskSignal, recordCoordinatedReportSignal } from '../account-risk.js';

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

const reportBody=z.object({
  targetUserId:z.string().uuid(),
  category:z.enum(['harassment','spam','impersonation','inappropriate_content','threats','other']),
  description:z.string().trim().max(2000).default(''),
  serverId:z.string().uuid().optional(),
  channelId:z.string().uuid().optional(),
  communityMessageId:z.string().uuid().optional(),
  directMessageId:z.string().uuid().optional()
}).strict().refine(v=>!(v.communityMessageId&&v.directMessageId),{message:'Only one message reference is allowed'});

const findingSchema=z.enum(['substantiated','unsubstantiated','inconclusive']);
async function applyReputationFinding(client:PoolClient,reportId:string,actorId:string,targetUserId:string,finding:'substantiated'|'unsubstantiated'|'inconclusive'){
  const delta=finding==='substantiated'?-12:0;
  await client.query('SELECT id FROM users WHERE id=$1 FOR UPDATE',[targetUserId]);
  const previous=await client.query<{delta:number}>('SELECT delta FROM account_reputation_events WHERE source_report_id=$1 FOR UPDATE',[reportId]);
  const previousDelta=previous.rows[0]?.delta??0;
  await client.query('INSERT INTO account_reputation_events(user_id,source_report_id,actor_id,finding,delta) VALUES($1,$2,$3,$4,$5) ON CONFLICT(source_report_id) DO UPDATE SET finding=EXCLUDED.finding,delta=EXCLUDED.delta,actor_id=EXCLUDED.actor_id,updated_at=now()',[targetUserId,reportId,actorId,finding,delta]);
  await client.query('UPDATE users SET reputation_score=GREATEST(0,LEAST(100,reputation_score+$2)) WHERE id=$1',[targetUserId,delta-previousDelta]);
}
async function recordReputationFinding(reportId:string,actorId:string,targetUserId:string,finding:'substantiated'|'unsubstantiated'|'inconclusive'){
  const client=await db.connect();
  try{
    await client.query('BEGIN');
    await applyReputationFinding(client,reportId,actorId,targetUserId,finding);
    await client.query('COMMIT');
  }catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
}
export async function registerReportRoutes(app:FastifyInstance) {
  app.get('/me/reputation',{preHandler:requireAuth},async(request)=>{
    const result=await db.query('SELECT u.reputation_score AS "score",u.email_verified_at AS "emailVerifiedAt",u.created_at AS "createdAt",(SELECT COUNT(*)::int FROM account_reputation_events e WHERE e.user_id=u.id AND e.finding=\'substantiated\') AS "confirmedFindings" FROM users u WHERE u.id=$1',[request.authUser!.id]);
    return {reputation:result.rows[0]};
  });
  app.post('/reports',{preHandler:requireAuth},async(request,reply)=>{
    const body=reportBody.safeParse(request.body);
    if(!body.success)return reply.code(400).send({error:'invalid_report',details:body.error.flatten()});
    const me=request.authUser!.id, value=body.data;
    if(value.targetUserId===me)return reply.code(400).send({error:'cannot_report_self'});
    const target=await db.query('SELECT 1 FROM users WHERE id=$1',[value.targetUserId]);
    if(!target.rowCount)return reply.code(404).send({error:'target_user_not_found'});

    if(value.communityMessageId) {
      const message=await db.query(
        'SELECT server_id AS "serverId",channel_id AS "channelId",sender_id AS "senderId" FROM community_messages WHERE id=$1',
        [value.communityMessageId]);
      const row=message.rows[0];
      if(!row||row.senderId!==value.targetUserId||!value.serverId||row.serverId!==value.serverId||(value.channelId&&row.channelId!==value.channelId))
        return reply.code(400).send({error:'community_message_reference_invalid'});
      const member=await db.query('SELECT 1 FROM community_members WHERE server_id=$1 AND user_id=$2',[value.serverId,me]);
      if(!member.rowCount)return reply.code(403).send({error:'membership_required'});
    } else if(value.directMessageId) {
      const message=await db.query(
        'SELECT sender_id AS "senderId",recipient_id AS "recipientId" FROM direct_messages WHERE id=$1 AND deleted_at IS NULL',
        [value.directMessageId]);
      const row=message.rows[0];
      if(!row||row.senderId!==value.targetUserId||row.recipientId!==me)
        return reply.code(400).send({error:'direct_message_reference_invalid'});
      if(value.serverId||value.channelId)return reply.code(400).send({error:'unexpected_community_reference'});
    } else if(value.serverId||value.channelId) {
      return reply.code(400).send({error:'message_reference_required_for_community_report'});
    }

    const inserted=await db.query(
      `INSERT INTO user_reports(reporter_id,target_user_id,server_id,channel_id,community_message_id,direct_message_id,category,description)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8)
       RETURNING id,status,created_at AS "createdAt"`,
      [me,value.targetUserId,value.serverId??null,value.channelId??null,value.communityMessageId??null,value.directMessageId??null,value.category,value.description]);
    try {
      const reporterBurst = await db.query<{ count: number }>(
        "SELECT count(*)::int AS count FROM user_reports WHERE reporter_id=$1 AND created_at>now()-interval '1 hour'",
        [me]
      );
      if ((reporterBurst.rows[0]?.count ?? 0) >= 5) {
        await recordRiskSignal(me, 'report_submission_burst', 10, {
          reportsInLastHour: reporterBurst.rows[0]?.count ?? 0
        });
      }
      const coordinated = await db.query<{ count: number }>(
        "SELECT count(DISTINCT reporter_id)::int AS count FROM user_reports WHERE target_user_id=$1 AND created_at>now()-interval '15 minutes'",
        [value.targetUserId]
      );
      await recordCoordinatedReportSignal(value.targetUserId, coordinated.rows[0]?.count ?? 0);
    } catch { /* Report submission remains available if risk telemetry is unavailable. */ }
    return reply.code(201).send({report:inserted.rows[0]});
  });

  app.get('/servers/:serverId/reports',{preHandler:requireAuth},async(request,reply)=>{
    const p=z.object({serverId:z.string().uuid()}).safeParse(request.params);
    const q=z.object({status:z.enum(['open','reviewing','resolved','dismissed']).optional()}).safeParse(request.query);
    if(!p.success||!q.success)return reply.code(400).send({error:'invalid_report_query'});
    if(!await hasPermission(p.data.serverId,request.authUser!.id,'manage_reports'))return reply.code(403).send({error:'manage_reports_permission_required'});
    const result=await db.query(
      `SELECT r.id,r.reporter_id AS "reporterId",COALESCE(reporter.username, 'Удалённый пользователь') AS "reporterUsername",
              r.target_user_id AS "targetUserId",COALESCE(target.username, 'Удалённый пользователь') AS "targetUsername",
              r.channel_id AS "channelId",r.community_message_id AS "communityMessageId",
              CASE WHEN r.community_message_id IS NULL THEN NULL WHEN cm.deleted_at IS NULL THEN cm.content ELSE '[сообщение удалено]' END AS "reportedMessage",
              r.category,r.description,r.status,r.reviewed_by AS "reviewedBy",
              r.reviewed_at AS "reviewedAt",r.resolution_note AS "resolutionNote",r.created_at AS "createdAt"
       FROM user_reports r LEFT JOIN users reporter ON reporter.id=r.reporter_id
       LEFT JOIN users target ON target.id=r.target_user_id
       LEFT JOIN community_messages cm ON cm.id=r.community_message_id
       WHERE r.server_id=$1 AND ($2::text IS NULL OR r.status=$2)
       ORDER BY CASE r.status WHEN 'open' THEN 0 WHEN 'reviewing' THEN 1 ELSE 2 END,r.created_at DESC LIMIT 200`,
      [p.data.serverId,q.data.status??null]);
    return {reports:result.rows};
  });

  app.patch('/servers/:serverId/reports/:reportId',{preHandler:requireAuth},async(request,reply)=>{
    const p=z.object({serverId:z.string().uuid(),reportId:z.string().uuid()}).safeParse(request.params);
    const b=z.object({status:z.enum(['reviewing','resolved','dismissed']),resolutionNote:z.string().trim().max(1000).default(''),finding:findingSchema.optional()}).strict().safeParse(request.body);
    if(!p.success||!b.success||(b.success&&b.data.finding&&b.data.status!=='resolved'))return reply.code(400).send({error:'invalid_report_update'});
    if(!await hasPermission(p.data.serverId,request.authUser!.id,'manage_reports'))return reply.code(403).send({error:'manage_reports_permission_required'});
    const updated=await db.query(
      `UPDATE user_reports SET status=$3,reviewed_by=$4,reviewed_at=now(),resolution_note=$5
       WHERE id=$1 AND server_id=$2 AND ($6::boolean=false OR target_user_id IS NOT NULL)
       RETURNING id,status,reviewed_at AS "reviewedAt",resolution_note AS "resolutionNote",target_user_id AS "targetUserId"`,
      [p.data.reportId,p.data.serverId,b.data.status,request.authUser!.id,b.data.resolutionNote,b.data.finding!==undefined]);
    if(!updated.rowCount){
      const existing=await db.query('SELECT target_user_id FROM user_reports WHERE id=$1 AND server_id=$2',[p.data.reportId,p.data.serverId]);
      if(existing.rowCount&&existing.rows[0].target_user_id===null)return reply.code(409).send({error:'reported_account_deleted'});
      return reply.code(404).send({error:'report_not_found'});
    }
    if(b.data.finding)await recordReputationFinding(p.data.reportId,request.authUser!.id,updated.rows[0].targetUserId,b.data.finding);
    await db.query(
      `INSERT INTO moderation_audit_log(server_id,actor_id,target_user_id,action,details)
       VALUES($1,$2,$3,'report_reviewed',$4::jsonb)`,
      [p.data.serverId,request.authUser!.id,updated.rows[0].targetUserId,JSON.stringify({reportId:p.data.reportId,status:b.data.status,note:b.data.resolutionNote})]);
    return {report:updated.rows[0]};
  });

  app.get('/servers/:serverId/audit-log',{preHandler:requireAuth},async(request,reply)=>{
    const p=z.object({serverId:z.string().uuid()}).safeParse(request.params);
    const q=z.object({limit:z.coerce.number().int().min(1).max(100).default(50)}).safeParse(request.query);
    if(!p.success||!q.success)return reply.code(400).send({error:'invalid_audit_query'});
    if(!await hasPermission(p.data.serverId,request.authUser!.id,'manage_reports'))return reply.code(403).send({error:'manage_reports_permission_required'});
    const result=await db.query(
      `SELECT l.id,l.actor_id AS "actorId",actor.username AS "actorUsername",
              l.target_user_id AS "targetUserId",target.username AS "targetUsername",
              l.action,l.details,l.created_at AS "createdAt"
       FROM moderation_audit_log l LEFT JOIN users actor ON actor.id=l.actor_id
       LEFT JOIN users target ON target.id=l.target_user_id
       WHERE l.server_id=$1 ORDER BY l.created_at DESC LIMIT $2`,
      [p.data.serverId,q.data.limit]);
    return {entries:result.rows};
  });

  app.get('/admin/reports',{preHandler:requireAuth},async(request,reply)=>{
    const admin=await db.query('SELECT is_platform_admin FROM users WHERE id=$1',[request.authUser!.id]);
    if(!admin.rows[0]?.is_platform_admin)return reply.code(403).send({error:'platform_admin_required'});
    const q=z.object({status:z.enum(['open','reviewing','resolved','dismissed']).optional()}).safeParse(request.query);
    if(!q.success)return reply.code(400).send({error:'invalid_report_query'});
    const result=await db.query(
      `SELECT r.id,r.reporter_id AS "reporterId",COALESCE(reporter.username, 'Удалённый пользователь') AS "reporterUsername",
              r.target_user_id AS "targetUserId",COALESCE(target.username, 'Удалённый пользователь') AS "targetUsername",
              r.direct_message_id AS "directMessageId",
              CASE WHEN r.direct_message_id IS NULL THEN NULL WHEN dm.deleted_at IS NULL THEN dm.content ELSE '[сообщение удалено]' END AS "reportedMessage",
              r.category,r.description,r.status,
              r.reviewed_by AS "reviewedBy",r.reviewed_at AS "reviewedAt",
              r.resolution_note AS "resolutionNote",r.created_at AS "createdAt"
       FROM user_reports r LEFT JOIN users reporter ON reporter.id=r.reporter_id
       LEFT JOIN users target ON target.id=r.target_user_id
       LEFT JOIN direct_messages dm ON dm.id=r.direct_message_id
       WHERE r.server_id IS NULL AND ($1::text IS NULL OR r.status=$1)
       ORDER BY r.created_at DESC LIMIT 200`,
      [q.data.status??null]);
    return {reports:result.rows};
  });

  app.patch('/admin/reports/:reportId',{preHandler:requireAuth},async(request,reply)=>{
    const p=z.object({reportId:z.string().uuid()}).safeParse(request.params);
    const b=z.object({status:z.enum(['reviewing','resolved','dismissed']),resolutionNote:z.string().trim().max(1000).default(''),finding:findingSchema.optional()}).strict().safeParse(request.body);
    if(!p.success||!b.success||(b.success&&b.data.finding&&b.data.status!=='resolved'))return reply.code(400).send({error:'invalid_report_update'});
    const outcome=await withPlatformAdminTransaction(request.authUser!.id,async client=>{
      const updated=await client.query(
        `UPDATE user_reports SET status=$2,reviewed_by=$3,reviewed_at=now(),resolution_note=$4
         WHERE id=$1 AND server_id IS NULL AND ($5::boolean=false OR target_user_id IS NOT NULL)
         RETURNING id,status,reviewed_at AS "reviewedAt",resolution_note AS "resolutionNote",target_user_id AS "targetUserId"`,
        [p.data.reportId,b.data.status,request.authUser!.id,b.data.resolutionNote,b.data.finding!==undefined]);
      if(!updated.rowCount){
        const existing=await client.query('SELECT target_user_id FROM user_reports WHERE id=$1 AND server_id IS NULL',[p.data.reportId]);
        return {error:existing.rowCount&&existing.rows[0].target_user_id===null?'reported_account_deleted':'report_not_found'} as const;
      }
      await client.query(
        `INSERT INTO moderation_audit_log(actor_id,target_user_id,action,details)
         VALUES($1,$2,'dm_report_reviewed',$3::jsonb)`,
        [request.authUser!.id,updated.rows[0].targetUserId,JSON.stringify({reportId:p.data.reportId,status:b.data.status,note:b.data.resolutionNote})]);
      if(b.data.finding)await applyReputationFinding(client,p.data.reportId,request.authUser!.id,updated.rows[0].targetUserId,b.data.finding);
      return {report:updated.rows[0]} as const;
    });
    if(!outcome.authorized)return reply.code(403).send({error:'platform_admin_required'});
    if('error' in outcome.value)return reply.code(outcome.value.error==='reported_account_deleted'?409:404).send({error:outcome.value.error});
    return {report:outcome.value.report};
  });
}
