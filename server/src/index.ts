import Fastify from 'fastify';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import { config } from './config.js';
import { checkDatabase, db } from './db.js';
import { registerAuthRoutes } from './routes/auth.js';
import { registerEmailRoutes } from './routes/email.js';
import { registerAccountControlRoutes } from './routes/account-control.js';
import { registerTrustedDeviceRoutes } from './routes/trusted-devices.js';
import { registerPasskeyRoutes } from './routes/passkeys.js';
import { registerSecurityNotificationRoutes } from './routes/security-notifications.js';
import { registerProfileRoutes } from './routes/profile.js';
import { registerSocialRoutes } from './routes/social.js';
import { registerCommunityRoutes } from './routes/communities.js';
import { registerGovernanceRoutes } from './routes/governance.js';
import { registerNotificationRoutes } from './routes/notifications.js';
import { registerAttachmentRoutes } from './routes/attachments.js';
import { registerReportRoutes } from './routes/reports.js';
import { registerModerationAppealRoutes } from './routes/moderation-appeals.js';
import { registerLinkSafetyRoutes } from './routes/link-safety.js';
import { registerSuspiciousActivityRoutes } from './routes/suspicious-activity.js';
import { registerPlatformAdminAccessRoutes } from './routes/platform-admin-access.js';
import { attachRealtime } from './realtime.js';
import { closeVoiceWorker } from './voice.js';
import { recordApiRequestAnomaly } from './api-request-anomaly.js';
import { checkCsrfRequest } from './csrf-protection.js';

export async function buildApp() {
  const app = Fastify({
    logger: {
      redact: {
        paths: [
          'req.url', 'req.query', 'req.body',
          'req.headers.authorization', 'req.headers.cookie', 'req.headers["set-cookie"]',
          'req.headers["x-api-key"]', 'req.headers["x-auth-token"]', 'res.headers["set-cookie"]',
          'req.body.password', 'req.body.currentPassword', 'req.body.newPassword',
          'req.body.code', 'req.body.token', 'req.body.refreshToken', 'req.body.accessToken',
          'req.body.recoveryCode', 'req.body.recoveryCodes', 'req.body.twoFactorCode',
          'req.body.secret', 'req.query.token'
        ],
        censor: '[REDACTED]'
      }
    },
    trustProxy: config.NODE_ENV === 'production',
    bodyLimit: 1_048_576
  });

  // Node HTTP server limits: reduce slow-header/slow-request exposure and
  // recycle excessively long-lived keep-alive connections.
  app.server.headersTimeout = 15_000;
  app.server.requestTimeout = 30_000;
  app.server.keepAliveTimeout = 5_000;
  app.server.maxRequestsPerSocket = 100;

  // Per-process load shedding. PostgreSQL-backed action limits remain shared
  // across API workers; these concurrency limits protect each worker locally.
  const MAX_IN_FLIGHT_REQUESTS = 150;
  const MAX_DB_WAITING_CLIENTS = 20;
  let activeRequests = 0;
  const admittedRequests = new WeakSet<object>();

  function releaseRequest(request: object) {
    if (!admittedRequests.delete(request)) return;
    activeRequests = Math.max(0, activeRequests - 1);
  }

  app.addHook('onRequest', async (request, reply) => {
    const path = request.url.split('?')[0];
    if (path === '/health') return;

    const csrf = checkCsrfRequest(request);
    if (!csrf.allowed) {
      return reply.code(403).send({ error: 'csrf_rejected', reason: csrf.reason });
    }

    if (activeRequests >= MAX_IN_FLIGHT_REQUESTS || db.waitingCount >= MAX_DB_WAITING_CLIENTS) {
      reply.header('Retry-After', '3');
      return reply.code(503).send({
        error: 'server_overloaded',
        message: 'Сервер временно перегружен. Повторите запрос позже.',
        retryAfterSeconds: 3
      });
    }

    activeRequests += 1;
    admittedRequests.add(request);
  });

  app.addHook('onError', (request, _reply, _error, done) => {
    releaseRequest(request);
    done();
  });

  app.addHook('onResponse', (request, reply, done) => {
    releaseRequest(request);
    // Avoid feeding our own overload responses into DB telemetry.
    if (reply.statusCode !== 503) {
      const routePath = request.routeOptions.url || request.url.split('?')[0] || 'unmatched-route';
      void recordApiRequestAnomaly(request.ip, routePath, reply.statusCode).catch((error) => {
        app.log.warn({ err: error }, 'API anomaly telemetry unavailable');
      });
    }
    done();
  });

  await app.register(helmet);
  await app.register(cors, {
    origin: config.corsOrigins,
    credentials: false
  });
  await app.register(rateLimit, {
    max: 100,
    timeWindow: '1 minute'
  });

  await app.register(registerAuthRoutes, { prefix: '/auth' });
  await app.register(registerEmailRoutes, { prefix: '/auth' });
  await app.register(registerAccountControlRoutes, { prefix: '/auth' });
  await app.register(registerTrustedDeviceRoutes, { prefix: '/auth' });
  await app.register(registerPasskeyRoutes, { prefix: '/auth' });
  await app.register(registerSecurityNotificationRoutes, { prefix: '/auth' });
  await app.register(registerProfileRoutes, { prefix: '/api' });
  await app.register(registerSocialRoutes, { prefix: '/api' });
  await app.register(registerCommunityRoutes, { prefix: '/api' });
  await app.register(registerGovernanceRoutes, { prefix: '/api' });
  await app.register(registerNotificationRoutes, { prefix: '/api' });
  await app.register(registerAttachmentRoutes, { prefix: '/api' });
  await app.register(registerReportRoutes, { prefix: '/api' });
  await app.register(registerModerationAppealRoutes, { prefix: '/api' });
  await app.register(registerLinkSafetyRoutes, { prefix: '/api' });
  await app.register(registerSuspiciousActivityRoutes, { prefix: '/api' });
  await app.register(registerPlatformAdminAccessRoutes, { prefix: '/api' });

  app.get('/health', async () => ({
    service: 'AVERON API',
    status: 'ok',
    timestamp: new Date().toISOString()
  }));

  app.get('/health/ready', async (_request, reply) => {
    try {
      await checkDatabase();
      return { service: 'AVERON API', status: 'ready', database: 'connected' };
    } catch (error) {
      app.log.error(error);
      return reply.code(503).send({
        service: 'AVERON API',
        status: 'not_ready',
        database: 'unavailable'
      });
    }
  });

  app.setErrorHandler((error, _request, reply) => {
    app.log.error(error);
    const statusCode = typeof error === 'object' && error !== null && 'statusCode' in error
      && typeof error.statusCode === 'number' && error.statusCode >= 400 ? error.statusCode : 500;
    return reply.code(statusCode).send({
      error: statusCode >= 500 ? 'internal_error' : 'request_error',
      message: statusCode >= 500 ? 'Внутренняя ошибка сервера' : error instanceof Error ? error.message : 'Ошибка запроса'
    });
  });

  return app;
}

async function main() {
  const app = await buildApp();
  const shutdown = async (signal: string) => {
    app.log.info({ signal }, 'Shutting down AVERON API');
    await app.close();
    await closeVoiceWorker();
    await db.end();
    process.exit(0);
  };

  process.once('SIGINT', () => void shutdown('SIGINT'));
  process.once('SIGTERM', () => void shutdown('SIGTERM'));

  try {
    await app.listen({ host: config.HOST, port: config.PORT });
    attachRealtime(app.server);
  } catch (error) {
    app.log.error(error);
    await db.end();
    process.exit(1);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  void main();
}
