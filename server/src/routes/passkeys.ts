import type { FastifyInstance, FastifyRequest } from 'fastify';
import { createHash, randomBytes } from 'node:crypto';
import argon2 from 'argon2';
import { SignJWT, jwtVerify } from 'jose';
import {
  generateAuthenticationOptions, generateRegistrationOptions,
  verifyAuthenticationResponse, verifyRegistrationResponse
} from '@simplewebauthn/server';
import { z } from 'zod';
import { db } from '../db.js';
import { decryptSecret } from '../secret-crypto.js';
import { config } from '../config.js';

type AuthUser = { id: string; email: string };
declare module 'fastify' { interface FastifyRequest { authUser?: AuthUser } }
const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
const rpID = new URL(config.PUBLIC_APP_URL).hostname;
const expectedOrigin = config.PUBLIC_APP_URL.replace(/\/+$/, '');
const labelSchema = z.string().trim().min(1).max(80);
const authSchema = z.object({ response: z.record(z.string(), z.unknown()) });
const registerOptionsSchema = z.object({ password: z.string().min(1).max(128), code: z.string().optional(), label: labelSchema });
const verifyRegisterSchema = z.object({ response: z.record(z.string(), z.unknown()), label: labelSchema });

async function requireAuth(request: FastifyRequest, reply: any) {
  const token = request.headers.authorization?.startsWith('Bearer ') ? request.headers.authorization.slice(7) : '';
  if (!token) return reply.code(401).send({ error: 'unauthorized' });
  try {
    const { payload } = await jwtVerify(token, config.jwtSecret, { algorithms: ['HS256'] });
    if (typeof payload.sub !== 'string' || typeof payload.email !== 'string' || typeof payload.sid !== 'string') throw new Error('invalid');
    const active = await db.query(
      'SELECT 1 FROM refresh_sessions s JOIN users u ON u.id=s.user_id WHERE s.id=$1 AND s.user_id=$2 AND s.revoked_at IS NULL AND s.expires_at>now() AND u.security_hold_at IS NULL',
      [payload.sid, payload.sub]
    );
    if (!active.rowCount) return reply.code(401).send({ error: 'session_revoked' });
    request.authUser = { id: payload.sub, email: payload.email };
  } catch { return reply.code(401).send({ error: 'unauthorized' }); }
}

async function storeChallenge(userId: string | null, purpose: 'register' | 'login', challenge: string) {
  await db.query('DELETE FROM webauthn_challenges WHERE expires_at < now()');
  await db.query(
    'INSERT INTO webauthn_challenges(user_id,purpose,challenge,expires_at) VALUES($1,$2,$3,now()+interval \'5 minutes\')',
    [userId, purpose, challenge]
  );
}
async function consumeChallenge(userId: string | null, purpose: 'register' | 'login', challenge: string) {
  const result = await db.query(
    'DELETE FROM webauthn_challenges WHERE id=(SELECT id FROM webauthn_challenges WHERE user_id IS NOT DISTINCT FROM $1 AND purpose=$2 AND challenge=$3 AND expires_at>now() ORDER BY created_at DESC FOR UPDATE SKIP LOCKED LIMIT 1) RETURNING id',
    [userId, purpose, challenge]
  );
  return Boolean(result.rowCount);
}

export async function registerPasskeyRoutes(app: FastifyInstance) {
  app.get('/passkeys', { preHandler: requireAuth }, async (request) => {
    const result = await db.query(
      'SELECT id,label,device_type,backed_up,created_at,last_used_at FROM passkeys WHERE user_id=$1 ORDER BY created_at DESC',
      [request.authUser!.id]
    );
    return { passkeys: result.rows.map((row: any) => ({
      id: row.id, label: row.label, deviceType: row.device_type, backedUp: row.backed_up,
      createdAt: row.created_at, lastUsedAt: row.last_used_at
    })) };
  });

  app.post('/passkeys/register/options', { preHandler: requireAuth, config: { rateLimit: { max: 5, timeWindow: '15 minutes' } } }, async (request, reply) => {
    const parsed = registerOptionsSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'invalid_input' });
    const user = await db.query<{ id: string; username: string; password_hash: string; two_factor_enabled: boolean; two_factor_secret: string | null }>(
      'SELECT id,username,password_hash,two_factor_enabled,two_factor_secret FROM users WHERE id=$1 AND security_hold_at IS NULL',
      [request.authUser!.id]
    );
    const account = user.rows[0];
    if (!account || !await argon2.verify(account.password_hash, parsed.data.password)) return reply.code(401).send({ error: 'invalid_credentials' });
    if (account.two_factor_enabled) {
      if (!parsed.data.code || !/^\d{6}$/.test(parsed.data.code)) return reply.code(401).send({ error: 'two_factor_required' });
      const { createHmac, timingSafeEqual } = await import('node:crypto');
      const secret = decryptSecret(account.two_factor_secret || '');
      const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits=0,value=0,bytes:number[]=[];
      for (const ch of secret.replace(/=+$/g,'').toUpperCase()) { const n=alphabet.indexOf(ch); if(n<0) return reply.code(401).send({error:'invalid_credentials'}); value=(value<<5)|n;bits+=5;if(bits>=8){bytes.push((value>>>(bits-8))&255);bits-=8;} }
      let valid=false;
      for(const drift of [-1,0,1]) { const msg=Buffer.alloc(8);msg.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)+drift));const digest=createHmac('sha1',Buffer.from(bytes)).update(msg).digest();const offset=digest[digest.length-1]!&15;const num=((digest[offset]!&127)<<24)|((digest[offset+1]!&255)<<16)|((digest[offset+2]!&255)<<8)|(digest[offset+3]!&255);const expected=Buffer.from(String(num%1000000).padStart(6,'0'));const actual=Buffer.from(parsed.data.code);if(timingSafeEqual(expected,actual)) valid=true; }
      if (!valid) return reply.code(401).send({ error: 'invalid_credentials' });
    }
    const existing = await db.query<{ credential_id: string; transports: string[] }>('SELECT credential_id,transports FROM passkeys WHERE user_id=$1',[account.id]);
    const options = await generateRegistrationOptions({
      rpName: 'AVERON', rpID, userID: Buffer.from(account.id), userName: account.username,
      userDisplayName: account.username, attestationType: 'none',
      excludeCredentials: existing.rows.map((item) => ({ id: item.credential_id, transports: item.transports as any })),
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' }
    });
    await storeChallenge(account.id,'register',options.challenge);
    return options;
  });

  app.post('/passkeys/register/verify', { preHandler: requireAuth, config: { rateLimit: { max: 5, timeWindow: '15 minutes' } } }, async (request, reply) => {
    const parsed = verifyRegisterSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({ error: 'invalid_input' });
    try {
      const response = parsed.data.response as any;
      const verified = await verifyRegistrationResponse({ response, expectedChallenge: async (challenge) => await consumeChallenge(request.authUser!.id,'register',challenge), expectedOrigin, expectedRPID: rpID, requireUserVerification: true });
      if (!verified.verified || !verified.registrationInfo) return reply.code(400).send({ error: 'registration_failed' });
      const credential = verified.registrationInfo.credential;
      const client = await db.connect();
      try {
        await client.query('BEGIN');
        await client.query(
          'INSERT INTO passkeys(user_id,credential_id,public_key,counter,transports,device_type,backed_up,label) VALUES($1,$2,$3,$4,$5,$6,$7,$8)',
          [request.authUser!.id, credential.id, Buffer.from(credential.publicKey), credential.counter, credential.transports || [], verified.registrationInfo.credentialDeviceType, verified.registrationInfo.credentialBackedUp, parsed.data.label]
        );
        await client.query(
          "INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,'passkey_added',$2,$3,$4::jsonb)",
          [request.authUser!.id, request.ip, (request.headers['user-agent'] || '').slice(0, 500), JSON.stringify({ label: parsed.data.label })]
        );
        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
      return { verified: true };
    } catch (error) {
      app.log.warn({err:error},'Passkey registration verification failed');
      return reply.code(400).send({error:'registration_failed'});
    }
  });

  app.delete('/passkeys/:id', { preHandler: requireAuth }, async (request: any, reply) => {
    const id = z.string().uuid().safeParse(request.params.id);
    if (!id.success) return reply.code(400).send({error:'invalid_input'});
    const client = await db.connect();
    let removed: { label: string } | undefined;
    try {
      await client.query('BEGIN');
      const result = await client.query<{ label: string }>(
        'DELETE FROM passkeys WHERE id=$1 AND user_id=$2 RETURNING label',
        [id.data, request.authUser!.id]
      );
      removed = result.rows[0];
      if (!removed) {
        await client.query('ROLLBACK');
        return reply.code(404).send({ error: 'passkey_not_found' });
      }
      await client.query(
        "INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent,details) VALUES($1,'passkey_removed',$2,$3,$4::jsonb)",
        [request.authUser!.id, request.ip, (request.headers['user-agent'] || '').slice(0, 500), JSON.stringify({ label: removed.label })]
      );
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK').catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
    return {removed:true};
  });

  app.post('/passkeys/login/options', { config: { rateLimit: { max: 10, timeWindow: '15 minutes' } } }, async (_request, reply) => {
    const options = await generateAuthenticationOptions({ rpID, userVerification: 'required' });
    await storeChallenge(null,'login',options.challenge);
    return options;
  });

  app.post('/passkeys/login/verify', { config: { rateLimit: { max: 10, timeWindow: '15 minutes' } } }, async (request, reply) => {
    const parsed = authSchema.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({error:'invalid_input'});
    try {
      const response = parsed.data.response as any;
      const found = await db.query<any>(
        'SELECT p.*,u.id AS account_id,u.username,u.email,u.two_factor_enabled,u.security_hold_at FROM passkeys p JOIN users u ON u.id=p.user_id WHERE p.credential_id=$1',
        [response.id]
      );
      const passkey = found.rows[0];
      if (!passkey || passkey.security_hold_at) return reply.code(401).send({error:'invalid_credentials'});
      const verified = await verifyAuthenticationResponse({
        response, expectedChallenge: async (challenge) => await consumeChallenge(null,'login',challenge),
        expectedOrigin, expectedRPID: rpID, requireUserVerification: true,
        credential: { id: passkey.credential_id, publicKey: new Uint8Array(passkey.public_key), counter: Number(passkey.counter), transports: passkey.transports as any }
      });
      if (!verified.verified) return reply.code(401).send({error:'invalid_credentials'});
      const userAgent = (request.headers['user-agent'] || '').slice(0, 500);
      if (passkey.two_factor_enabled) {
        const challengeToken = await new SignJWT({ purpose: 'averon-2fa-login' })
          .setProtectedHeader({ alg: 'HS256' })
          .setSubject(passkey.account_id)
          .setIssuedAt()
          .setExpirationTime('5m')
          .sign(config.jwtSecret);
        const client = await db.connect();
        try {
          await client.query('BEGIN');
          const account = await client.query(
            'SELECT id FROM users WHERE id=$1 AND security_hold_at IS NULL FOR SHARE',
            [passkey.account_id]
          );
          if (!account.rowCount) {
            await client.query('ROLLBACK');
            return reply.code(401).send({ error: 'invalid_credentials' });
          }
          const updated = await client.query(
            'UPDATE passkeys SET counter=GREATEST(counter,$1),last_used_at=now() WHERE id=$2 AND user_id=$3 RETURNING id',
            [verified.authenticationInfo.newCounter, passkey.id, passkey.account_id]
          );
          if (!updated.rowCount) {
            await client.query('ROLLBACK');
            return reply.code(401).send({ error: 'invalid_credentials' });
          }
          await client.query(
            "INSERT INTO two_factor_login_challenges(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '5 minutes')",
            [sha256(challengeToken), passkey.account_id]
          );
          await client.query(
            "INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent) VALUES($1,'passkey_login_2fa_required',$2,$3)",
            [passkey.account_id, request.ip, userAgent]
          );
          await client.query('COMMIT');
        } catch (error) {
          await client.query('ROLLBACK').catch(() => undefined);
          throw error;
        } finally {
          client.release();
        }
        return { requiresTwoFactor: true, challengeToken };
      }

      const refreshToken = randomBytes(48).toString('base64url');
      const client = await db.connect();
      let sessionId: string | undefined;
      try {
        await client.query('BEGIN');
        const account = await client.query(
          'SELECT id FROM users WHERE id=$1 AND security_hold_at IS NULL FOR SHARE',
          [passkey.account_id]
        );
        if (!account.rowCount) {
          await client.query('ROLLBACK');
          return reply.code(401).send({ error: 'invalid_credentials' });
        }
        const updated = await client.query(
          'UPDATE passkeys SET counter=GREATEST(counter,$1),last_used_at=now() WHERE id=$2 AND user_id=$3 RETURNING id',
          [verified.authenticationInfo.newCounter, passkey.id, passkey.account_id]
        );
        if (!updated.rowCount) {
          await client.query('ROLLBACK');
          return reply.code(401).send({ error: 'invalid_credentials' });
        }
        const session = await client.query<{ id: string }>(
          'INSERT INTO refresh_sessions(user_id,token_hash,expires_at,user_agent,ip_address,last_used_at) VALUES($1,$2,$3,$4,$5,now()) RETURNING id',
          [passkey.account_id, sha256(refreshToken), new Date(Date.now() + config.REFRESH_TOKEN_TTL_DAYS * 86400000), userAgent, request.ip]
        );
        sessionId = session.rows[0]?.id;
        if (!sessionId) throw new Error('Passkey session was not created');
        await client.query(
          "INSERT INTO account_security_events(user_id,event_type,ip_address,user_agent) VALUES($1,'passkey_login',$2,$3)",
          [passkey.account_id, request.ip, userAgent]
        );
        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw error;
      } finally {
        client.release();
      }
      const accessToken = await new SignJWT({ email: passkey.email, sid: sessionId })
        .setProtectedHeader({ alg: 'HS256' })
        .setSubject(passkey.account_id)
        .setIssuedAt()
        .setExpirationTime(config.ACCESS_TOKEN_TTL_SECONDS + 's')
        .sign(config.jwtSecret);
      return { user: { id: passkey.account_id, username: passkey.username, email: passkey.email }, accessToken, refreshToken, tokenType: 'Bearer' };
    } catch (error) {
      app.log.warn({err:error},'Passkey authentication failed');
      return reply.code(401).send({error:'invalid_credentials'});
    }
  });
}
