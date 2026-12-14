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

export async function registerSuspiciousActivityRoutes(app:FastifyInstance) {
  app.get('/admin/security-alerts',{preHandler:requireAuth},async(request,reply)=>{
        const q=z.object({limit:z.coerce.number().int().min(1).max(100).default(50),includeReviewed:z.enum(['true','false']).transform(value=>value==='true').default(false)}).safeParse(request.query);
    if(!q.success)return reply.code(400).send({error:'invalid_security_alert_query'});
    const outcome=await withPlatformAdminTransaction(request.authUser!.id,async client=>{
    const result=await client.query(
      `SELECT e.id,e.signal_type AS "signalType",e.risk_points AS "riskPoints",
              e.details,e.created_at AS "createdAt",e.reviewed_at AS "reviewedAt",
              actor.username AS "actorUsername",subject.username AS "subjectUsername",
              community.name AS "communityName"
       FROM suspicious_activity_events e
       LEFT JOIN users actor ON actor.id=e.actor_id
       LEFT JOIN users subject ON subject.id=e.subject_user_id
       LEFT JOIN community_servers community ON community.id=e.community_id
       WHERE ($1::boolean OR e.reviewed_at IS NULL)
       ORDER BY e.created_at DESC LIMIT $2`,
      [q.data.includeReviewed,q.data.limit]
    );
    return {events:result.rows,scoreMeaning:'Сигналы требуют проверки и не являются доказательством нарушения.'};
      return {events:result.rows,scoreMeaning:'Сигналы требуют проверки и не являются доказательством нарушения.'};
    });
    if(!outcome.authorized)return reply.code(403).send({error:'platform_admin_required'});
    return outcome.value;
  });


  app.get('/admin/suspicious-accounts',{preHandler:requireAuth},async(request,reply)=>{
        const q=z.object({limit:z.coerce.number().int().min(1).max(100).default(50),includeReviewed:z.coerce.boolean().default(false)}).safeParse(request.query);
    if(!q.success)return reply.code(400).send({error:'invalid_suspicious_activity_query'});
    const outcome=await withPlatformAdminTransaction(request.authUser!.id,async client=>{
    const result=await client.query(
      `WITH actor_scores AS (
         SELECT actor_id AS user_id, LEAST(100,SUM(risk_points))::int AS risk_score,
                COUNT(*)::int AS signal_count, MAX(created_at) AS last_signal_at
         FROM suspicious_activity_events
         WHERE actor_id IS NOT NULL AND created_at>now()-interval '30 days'
           AND ($1::boolean OR reviewed_at IS NULL)
         GROUP BY actor_id
         HAVING SUM(risk_points)>=8
       )
       SELECT u.id AS "userId",u.username,u.created_at AS "createdAt",
              s.risk_score AS "riskScore",s.signal_count AS "signalCount",
              s.last_signal_at AS "lastSignalAt",
              COALESCE((SELECT json_agg(json_build_object(
                'id',e.id,'type',e.signal_type,'riskPoints',e.risk_points,
                'details',e.details,'createdAt',e.created_at,'reviewedAt',e.reviewed_at
              ) ORDER BY e.created_at DESC) FROM suspicious_activity_events e
                WHERE e.actor_id=u.id AND e.created_at>now()-interval '30 days'
                  AND ($1::boolean OR e.reviewed_at IS NULL)),'[]'::json) AS signals,
              EXISTS(SELECT 1 FROM account_moderation_restrictions r
                WHERE r.user_id=u.id AND r.revoked_at IS NULL AND r.expires_at>now()) AS "hasActiveRestriction"
       FROM actor_scores s JOIN users u ON u.id=s.user_id
       ORDER BY s.risk_score DESC,s.last_signal_at DESC LIMIT $2`,
      [q.data.includeReviewed,q.data.limit]
    );
    const protective=await client.query(
      `SELECT e.id,e.subject_user_id AS "subjectUserId",u.username AS "subjectUsername",
              e.signal_type AS "signalType",e.details,e.created_at AS "createdAt"
       FROM suspicious_activity_events e JOIN users u ON u.id=e.subject_user_id
       WHERE e.signal_type IN ('coordinated_reports_target','login_attack_target') AND e.reviewed_at IS NULL
       ORDER BY e.created_at DESC LIMIT 100`
    );
    const communityReviews=await client.query(
      `SELECT e.id,e.community_id AS "communityId",s.name AS "communityName",
              e.details,e.created_at AS "createdAt"
       FROM suspicious_activity_events e JOIN community_servers s ON s.id=e.community_id
       WHERE e.signal_type='community_join_burst' AND e.reviewed_at IS NULL
       ORDER BY e.created_at DESC LIMIT 100`
    );
    const loginIpSprays=await client.query(
      `SELECT e.id,e.details,e.created_at AS "createdAt"
       FROM suspicious_activity_events e
       WHERE e.signal_type='login_ip_spray' AND e.reviewed_at IS NULL
       ORDER BY e.created_at DESC LIMIT 100`
    );
    const apiRequestAnomalies=await client.query(
      `SELECT e.id,e.signal_type AS "signalType",e.details,e.created_at AS "createdAt"
       FROM suspicious_activity_events e
       WHERE e.signal_type IN ('api_error_burst','api_route_probe') AND e.reviewed_at IS NULL
       ORDER BY e.created_at DESC LIMIT 100`
    );

      return {
      accounts:result.rows,
      protectiveReviews:protective.rows,
      communityReviews:communityReviews.rows,
      loginIpSprays:loginIpSprays.rows,
      apiRequestAnomalies:apiRequestAnomalies.rows,
      scoreMeaning:'Review priority only. Signals are not proof of wrongdoing and do not trigger automatic penalties.'
    };
    });
    if(!outcome.authorized)return reply.code(403).send({error:'platform_admin_required'});
    return outcome.value;
  });

  app.patch('/admin/suspicious-accounts/:userId/review',{preHandler:requireAuth},async(request,reply)=>{
    const p=z.object({userId:z.string().uuid()}).safeParse(request.params);
    const b=z.object({note:z.string().trim().max(500).default('')}).strict().safeParse(request.body);
    if(!p.success||!b.success)return reply.code(400).send({error:'invalid_review'});
    const result=await withPlatformAdminTransaction(request.authUser!.id,async client=>{
      const updated=await client.query(
        `UPDATE suspicious_activity_events SET reviewed_at=now(),reviewed_by=$2
         WHERE (actor_id=$1 OR subject_user_id=$1) AND reviewed_at IS NULL RETURNING id`,
        [p.data.userId,request.authUser!.id]
      );
      await client.query(
        `INSERT INTO moderation_audit_log(actor_id,target_user_id,action,details)
         VALUES($1,$2,'suspicious_activity_reviewed',$3::jsonb)`,
        [request.authUser!.id,p.data.userId,JSON.stringify({reviewedEvents:updated.rowCount,note:b.data.note})]
      );
      return updated.rowCount;
    });
    if(!result.authorized)return reply.code(403).send({error:'platform_admin_required'});
    return {reviewedEvents:result.value};
  });

  app.patch('/admin/suspicious-activity/:eventId/review',{preHandler:requireAuth},async(request,reply)=>{
    const p=z.object({eventId:z.string().uuid()}).safeParse(request.params);
    if(!p.success)return reply.code(400).send({error:'invalid_event_id'});
    const result=await withPlatformAdminTransaction(request.authUser!.id,async client=>{
      const updated=await client.query(
        `UPDATE suspicious_activity_events SET reviewed_at=now(),reviewed_by=$2
         WHERE id=$1 AND reviewed_at IS NULL RETURNING id,signal_type AS "signalType"`,
        [p.data.eventId,request.authUser!.id]
      );
      return updated.rows[0]??null;
    });
    if(!result.authorized)return reply.code(403).send({error:'platform_admin_required'});
    if(!result.value)return reply.code(404).send({error:'unreviewed_event_not_found'});
    return {reviewed:true,event:result.value};
  });
}
