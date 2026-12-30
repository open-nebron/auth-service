import { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import { Redis } from 'ioredis';
import { z } from 'zod';
import { AuthService } from './service.js';
import { KeyManager } from '../keys/key-manager.js';
import { Database } from '../../lib/db.js';
import { RedisClientManager } from '../../lib/redis.js';
import { Config } from '../../lib/config.js';
import {
  refreshSchema,
  logoutSchema,
} from './schemas.js';
import { ValidationError, UnauthorizedError, ForbiddenError, MissingRefreshTokenError, TokenRevokedError } from '../../lib/errors.js';

export function registerAuthRoutes(
  app: FastifyInstance,
  options: {
    authService: AuthService;
    keyManager: KeyManager;
    db: Database;
    redisManager: RedisClientManager;
    redisClient: Redis;
    config: Config;
  }
): void {
  const { authService, keyManager, db, redisManager, config } = options;

  const getCookieOptions = () => ({
    path: config.COOKIE_PATH || '/',
    httpOnly: true,
    secure: config.COOKIE_SECURE,
    sameSite: config.COOKIE_SAME_SITE,
    domain: config.COOKIE_DOMAIN,
    maxAge: config.REFRESH_TOKEN_TTL_DAYS * 86400,
  });

  const getClearCookieOptions = () => ({
    path: config.COOKIE_PATH || '/',
    httpOnly: true,
    secure: config.COOKIE_SECURE,
    sameSite: config.COOKIE_SAME_SITE,
    domain: config.COOKIE_DOMAIN,
    maxAge: 0,
  });

  // POST /auth/register — disabled (Zenuxs OAuth only)
  app.post('/auth/register', async (_request: FastifyRequest, _reply: FastifyReply) => {
    throw new ForbiddenError('Password registration is disabled. Please sign in with Zenuxs.');
  });

  // POST /auth/login — disabled (Zenuxs OAuth only)
  app.post('/auth/login', async (_request: FastifyRequest, _reply: FastifyReply) => {
    throw new ForbiddenError('Password login is disabled. Please sign in with Zenuxs.');
  });

  // POST /auth/login/cookie — disabled (Zenuxs OAuth only)
  app.post('/auth/login/cookie', async (_request: FastifyRequest, _reply: FastifyReply) => {
    throw new ForbiddenError('Password login is disabled. Please sign in with Zenuxs.');
  });

  // POST /auth/refresh
  // Web and mobile clients keep short-lived access tokens strictly in memory
  // and refresh across page reloads/tabs, so allow 120/min per IP cleanly.
  app.post(
    '/auth/refresh',
    {
      config: {
        rateLimit: {
          max: 120,
          timeWindow: 60 * 1000, // 120 per minute per IP
        },
      },
    },
    async (request: FastifyRequest, reply: FastifyReply) => {
      const parsed = refreshSchema.safeParse(request.body);
      if (!parsed.success) {
        const msg = parsed.error.issues.map((i) => i.message).join('; ');
        throw new ValidationError(msg);
      }

      const userAgent = request.headers['user-agent'] as string | undefined;
      const ip = request.ip;

      const result = await authService.refresh(parsed.data, { userAgent, ip });
      return reply.status(200).send(result);
    }
  );

  // POST /auth/refresh/cookie
  // Next.js App Router refreshes access tokens via HttpOnly cookie on each
  // hard page navigation or tab open; 120/min per IP prevents false 429 logouts.
  app.post(
    '/auth/refresh/cookie',
    {
      config: {
        rateLimit: {
          max: 120,
          timeWindow: 60 * 1000,
        },
      },
    },
    async (request: FastifyRequest, reply: FastifyReply) => {
      const refreshToken = request.cookies?.refresh_token;
      if (!refreshToken) {
        throw new MissingRefreshTokenError('Missing refresh token cookie');
      }

      const userAgent = request.headers['user-agent'] as string | undefined;
      const ip = request.ip;

      try {
        const result = await authService.refresh({ refreshToken }, { userAgent, ip });

        reply.setCookie('refresh_token', result.refreshToken, getCookieOptions());

        return reply.status(200).send({
          accessToken: result.accessToken,
          expiresIn: result.expiresIn,
        });
      } catch (err) {
        if (err instanceof TokenRevokedError) {
          reply.clearCookie('refresh_token', getClearCookieOptions());
        }
        throw err;
      }
    }
  );

  // POST /auth/logout
  app.post(
    '/auth/logout',
    async (request: FastifyRequest, reply: FastifyReply) => {
      const parsed = logoutSchema.safeParse(request.body);
      if (!parsed.success) {
        const msg = parsed.error.issues.map((i) => i.message).join('; ');
        throw new ValidationError(msg);
      }

      await authService.logout(parsed.data);
      return reply.status(204).send();
    }
  );

  // POST /auth/logout/cookie
  app.post(
    '/auth/logout/cookie',
    async (request: FastifyRequest, reply: FastifyReply) => {
      const refreshToken = request.cookies?.refresh_token;
      if (refreshToken) {
        await authService.logout({ refreshToken });
      }

      reply.clearCookie('refresh_token', getClearCookieOptions());

      return reply.status(204).send();
    }
  );

  // GET /auth/me
  app.get(
    '/auth/me',
    async (request: FastifyRequest, reply: FastifyReply) => {
      const authHeader = request.headers.authorization;
      if (!authHeader || !authHeader.startsWith('Bearer ')) {
        throw new UnauthorizedError('Missing or invalid Authorization header');
      }

      const token = authHeader.slice(7).trim();
      if (!token) {
        throw new UnauthorizedError('Missing access token');
      }

      const result = await authService.me(token);
      return reply.status(200).send(result);
    }
  );

  async function authenticateBearer(request: FastifyRequest): Promise<{ userId: string; sessionId: string }> {
    const authHeader = request.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      throw new UnauthorizedError('Missing or invalid Authorization header');
    }
    const token = authHeader.slice(7).trim();
    if (!token) {
      throw new UnauthorizedError('Missing access token');
    }
    const payload = await keyManager.verifyAccessToken(token);
    return {
      userId: payload.sub,
      sessionId: payload.sid,
    };
  }

  // GET /auth/sessions
  app.get(
    '/auth/sessions',
    async (request: FastifyRequest, reply: FastifyReply) => {
      const { userId, sessionId } = await authenticateBearer(request);
      const result = await authService.getSessions(userId, sessionId);
      return reply.status(200).send(result);
    }
  );

  // DELETE /auth/sessions/:sessionId
  app.delete(
    '/auth/sessions/:sessionId',
    async (request: FastifyRequest, reply: FastifyReply) => {
      const { userId, sessionId } = await authenticateBearer(request);
      const { sessionId: targetSessionId } = request.params as { sessionId: string };
      const { isCurrent } = await authService.revokeSession(userId, targetSessionId, sessionId);
      if (isCurrent) {
        reply.clearCookie('refresh_token', getClearCookieOptions());
      }
      return reply.status(204).send();
    }
  );

  // DELETE /auth/sessions
  app.delete(
    '/auth/sessions',
    async (request: FastifyRequest, reply: FastifyReply) => {
      const { userId, sessionId } = await authenticateBearer(request);
      const { revokedCount } = await authService.revokeOtherSessions(userId, sessionId);
      return reply.header('X-Revoked-Count', String(revokedCount)).status(204).send();
    }
  );

  // GET /.well-known/jwks.json
  app.get(
    '/.well-known/jwks.json',
    async (_request: FastifyRequest, reply: FastifyReply) => {
      reply.header('Cache-Control', 'public, max-age=3600');
      return reply.status(200).send(keyManager.getJwks());
    }
  );

  // GET /health
  app.get(
    '/health',
    async (_request: FastifyRequest, reply: FastifyReply) => {
      const [dbOk, redisOk] = await Promise.all([
        db.ping(),
        redisManager.ping(),
      ]);

      const isHealthy = dbOk && redisOk;
      const statusCode = isHealthy ? 200 : 503;

      return reply.status(statusCode).send({
        status: isHealthy ? 'ok' : 'error',
        db: dbOk ? 'ok' : 'error',
        redis: redisOk ? 'ok' : 'error',
      });
    }
  );

  // POST /internal/users/:userId/revoke-sessions
  app.post(
    '/internal/users/:userId/revoke-sessions',
    async (request: FastifyRequest, reply: FastifyReply) => {
      const tokenHeader =
        (request.headers['x-internal-token'] as string) ||
        (request.headers.authorization?.replace(/^Bearer\s+/i, '') as string);

      if (!tokenHeader || tokenHeader !== config.INTERNAL_TOKEN) {
        throw new ForbiddenError('Invalid or missing internal token');
      }

      const { userId } = request.params as { userId: string };
      const count = await authService.revokeAllUserSessions(userId);
      return reply.status(200).send({ success: true, revokedCount: count });
    }
  );

  // POST /internal/oauth2/user-app-token — mints delegated RS256 User App access_token
  const userAppTokenSchema = z.object({
    userId: z.string().min(1),
    botId: z.string().min(1),
    scopes: z.array(z.string().min(1)).default([]),
    expiresInSeconds: z.coerce.number().int().min(60).max(2_592_000).optional().default(86400),
  });

  app.post(
    '/internal/oauth2/user-app-token',
    async (request: FastifyRequest, reply: FastifyReply) => {
      const tokenHeader =
        (request.headers['x-internal-token'] as string) ||
        (request.headers.authorization?.replace(/^Bearer\s+/i, '') as string);

      if (!tokenHeader || tokenHeader !== config.INTERNAL_TOKEN) {
        throw new ForbiddenError('Invalid or missing internal token');
      }

      const body = userAppTokenSchema.parse(request.body ?? {});
      const accessToken = await keyManager.signUserAppToken(
        {
          userId: body.userId,
          botId: body.botId,
          scopes: body.scopes,
        },
        body.expiresInSeconds
      );

      return reply.status(200).send({
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: body.expiresInSeconds,
      });
    }
  );

  const byEmailHashSchema = z.object({
    hashes: z.array(z.string().trim().min(1).max(128)).max(5000),
  });

  // POST /internal/users/by-email-hash
  app.post(
    '/internal/users/by-email-hash',
    async (request: FastifyRequest, reply: FastifyReply) => {
      const tokenHeader =
        (request.headers['x-internal-token'] as string) ||
        (request.headers.authorization?.replace(/^Bearer\s+/i, '') as string);

      if (!tokenHeader || tokenHeader !== config.INTERNAL_TOKEN) {
        throw new ForbiddenError('Invalid or missing internal token');
      }

      const parsed = byEmailHashSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        const msg = parsed.error.issues.map((i) => i.message).join('; ');
        throw new ValidationError(msg);
      }

      const matches = await authService.findUsersByEmailHashes(parsed.data.hashes);
      if (matches.length === 0) {
        return reply.status(200).send({ users: [] });
      }

      let profileMap = new Map<
        string,
        { username: string | null; name: string | null; avatarUrl: string | null; verified: boolean }
      >();

      if (config.CORE_URL) {
        try {
          const coreRes = await fetch(`${config.CORE_URL.replace(/\/+$/, '')}/internal/users/batch`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'x-internal-token': config.INTERNAL_TOKEN,
            },
            body: JSON.stringify({ userIds: matches.map((m) => m.userId) }),
            signal: AbortSignal.timeout(3000),
          });
          if (coreRes.ok) {
            const body = (await coreRes.json()) as {
              users?: Record<
                string,
                {
                  username?: string | null;
                  name?: string | null;
                  avatarUrl?: string | null;
                  verified?: boolean;
                }
              >;
            };
            for (const [uid, prof] of Object.entries(body.users || {})) {
              profileMap.set(uid, {
                username: prof.username ?? null,
                name: prof.name ?? null,
                avatarUrl: prof.avatarUrl ?? null,
                verified: Boolean(prof.verified),
              });
            }
          }
        } catch {
          // Best-effort profile enrichment
        }
      }

      return reply.status(200).send({
        users: matches.map((m) => {
          const p = profileMap.get(m.userId);
          return {
            userId: m.userId,
            emailHash: m.emailHash,
            username: p?.username ?? null,
            name: p?.name ?? null,
            avatarUrl: p?.avatarUrl ?? null,
            verified: p?.verified ?? false,
          };
        }),
      });
    }
  );

  const byUserIdsSchema = z.object({
    userIds: z.array(z.string().trim().min(1)).max(500),
  });

  // POST /internal/users/emails
  app.post(
    '/internal/users/emails',
    async (request: FastifyRequest, reply: FastifyReply) => {
      const tokenHeader =
        (request.headers['x-internal-token'] as string) ||
        (request.headers.authorization?.replace(/^Bearer\s+/i, '') as string);

      if (!tokenHeader || tokenHeader !== config.INTERNAL_TOKEN) {
        throw new ForbiddenError('Invalid or missing internal token');
      }

      const parsed = byUserIdsSchema.safeParse(request.body ?? {});
      if (!parsed.success) {
        const msg = parsed.error.issues.map((i) => i.message).join('; ');
        throw new ValidationError(msg);
      }

      const users = await authService.findUserEmailsByIds(parsed.data.userIds);
      return reply.status(200).send({ users });
    }
  );

  // GET /auth/zenuxs/config — public PKCE config for frontend
  app.get('/auth/zenuxs/config', async (_request: FastifyRequest, reply: FastifyReply) => {
    const authServer = (config.ZENUXS_ACCOUNT_URL || 'https://api.auth.zenuxs.in').trim().replace(/\/+$/, '');
    const clientId = (config.ZENUXS_OAUTH_CLIENT_ID || '').trim();
    return reply.status(200).send({
      enabled: Boolean(clientId),
      authServer,
      clientId,
      scope: 'openid profile email',
      redirectPath: '/oauth/callback',
    });
  });

  // POST /auth/zenuxs/exchange — PKCE authorization code exchange (public client)
  app.post('/auth/zenuxs/exchange', async (request: FastifyRequest, reply: FastifyReply) => {
    const body = (request.body || {}) as {
      code?: string;
      codeVerifier?: string;
      redirectUri?: string;
      attribution?: {
        platform?: string;
        referrer?: string;
        inviteCode?: string;
        spaceId?: string;
        spaceName?: string;
      };
    };
    const code = (body.code || '').trim();
    const codeVerifier = (body.codeVerifier || '').trim();
    const redirectUri = (body.redirectUri || config.ZENUXS_OAUTH_REDIRECT_URI || '').trim();

    if (!code || !redirectUri) {
      throw new ValidationError('Missing authorization code or redirectUri');
    }

    const baseUrl = (config.ZENUXS_ACCOUNT_URL || 'https://api.auth.zenuxs.in').trim().replace(/\/+$/, '');
    const clientId = (config.ZENUXS_OAUTH_CLIENT_ID || '').trim();
    if (!clientId) {
      throw new ValidationError('Zenuxs OAuth client ID is not configured');
    }

    const payload: Record<string, string> = {
      grant_type: 'authorization_code',
      code,
      client_id: clientId,
      redirect_uri: redirectUri,
    };
    if (codeVerifier) payload.code_verifier = codeVerifier;
    if (config.ZENUXS_OAUTH_CLIENT_SECRET) payload.client_secret = config.ZENUXS_OAUTH_CLIENT_SECRET;

    const tokenRes = await fetch(`${baseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!tokenRes.ok) {
      const errText = await tokenRes.text().catch(() => '');
      request.log.warn({ status: tokenRes.status, errText: errText.slice(0, 300) }, 'Zenuxs OAuth token exchange failed');
      throw new UnauthorizedError('Failed to exchange Zenuxs OAuth code');
    }

    const tokenData = (await tokenRes.json()) as {
      id_token?: string;
      access_token?: string;
      sub?: string;
      email?: string;
      name?: string;
      picture?: string;
      avatar?: string;
    };
    const zenuxsToken = tokenData.id_token || tokenData.access_token || '';
    let zenuxsSub = tokenData.sub || '';
    let email = tokenData.email || '';
    let displayName = tokenData.name || '';
    let avatarUrl = tokenData.picture || tokenData.avatar || '';

    if (zenuxsToken && (!zenuxsSub || !email || !displayName || !avatarUrl)) {
      const parts = zenuxsToken.split('.');
      if (parts.length === 3 && parts[1]) {
        try {
          const decoded = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as {
            sub?: string;
            email?: string;
            name?: string;
            picture?: string;
            avatar?: string;
          };
          zenuxsSub = zenuxsSub || decoded.sub || '';
          email = email || decoded.email || '';
          displayName = displayName || decoded.name || '';
          avatarUrl = avatarUrl || decoded.picture || decoded.avatar || '';
        } catch {
          // Fall through to userinfo
        }
      }
      if (!zenuxsSub || !email || !displayName || !avatarUrl) {
        const uiRes = await fetch(`${baseUrl}/oauth/userinfo`, {
          headers: { Authorization: `Bearer ${tokenData.access_token || zenuxsToken}` },
        });
        if (uiRes.ok) {
          const ui = (await uiRes.json()) as {
            sub?: string;
            id?: string;
            email?: string;
            name?: string;
            picture?: string;
            avatar?: string;
          };
          zenuxsSub = zenuxsSub || ui.sub || ui.id || '';
          email = email || ui.email || '';
          displayName = displayName || ui.name || '';
          avatarUrl = avatarUrl || ui.picture || ui.avatar || '';
        }
      }
    }

    if (!zenuxsSub || !email) {
      throw new ValidationError('Missing Zenuxs sub or email from OAuth provider');
    }

    const result = await authService.loginWithZenuxsOAuth(
      { zenuxsSub, email },
      { userAgent: request.headers['user-agent'], ip: request.ip }
    );

    // Best-effort sync display name and avatar from Zenuxs Account into Nebron core-backend
    let nebronUserId = '';
    try {
      const parts = result.accessToken.split('.');
      if (parts.length === 3 && parts[1]) {
        const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as { sub?: string };
        nebronUserId = claims.sub || '';
      }
    } catch {
      // ignore
    }

    const ua = String(request.headers['user-agent'] || '').toLowerCase();
    const inferredPlatform = ua.includes('electron') || ua.includes('tauri') || ua.includes('nebron-desktop')
      ? 'desktop'
      : ua.includes('okhttp') || ua.includes('expo') || ua.includes('android') || ua.includes('iphone') || ua.includes('ipad')
        ? 'mobile'
        : 'web';
    const attrPayload = {
      platform: body.attribution?.platform?.trim() || inferredPlatform,
      referrer: body.attribution?.referrer?.trim() || undefined,
      inviteCode: body.attribution?.inviteCode?.trim() || undefined,
      spaceId: body.attribution?.spaceId?.trim() || undefined,
      spaceName: body.attribution?.spaceName?.trim() || undefined,
    };

    const coreInternalUrl = (process.env.CORE_INTERNAL_URL || 'http://core:4002').replace(/\/+$/, '');
    const internalToken = (process.env.INTERNAL_TOKEN || '').trim();
    if (internalToken && (nebronUserId || email)) {
      fetch(`${coreInternalUrl}/internal/profiles/sync-zenuxs`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-internal-token': internalToken,
        },
        body: JSON.stringify({
          userId: nebronUserId || undefined,
          zenuxsUserId: result.zenuxsUserId,
          email,
          name: displayName || undefined,
          avatarUrl: avatarUrl || undefined,
          attribution: attrPayload,
        }),
      }).catch(() => undefined);
    }

    reply.setCookie('refresh_token', result.refreshToken, getCookieOptions());
    return reply.status(200).send({
      accessToken: result.accessToken,
      refreshToken: result.refreshToken,
      expiresIn: result.expiresIn,
      zenuxsUserId: result.zenuxsUserId,
    });
  });

  // GET /auth/zenuxs — Start Zenuxs OAuth flow
  app.get(
    '/auth/zenuxs',
    async (_request: FastifyRequest, reply: FastifyReply) => {
      const baseUrl = (config.ZENUXS_ACCOUNT_URL || 'https://api.auth.zenuxs.in').trim().replace(/\/+$/, '');
      const params = new URLSearchParams({
        response_type: 'code',
        client_id: config.ZENUXS_OAUTH_CLIENT_ID || 'nebron',
        redirect_uri: config.ZENUXS_OAUTH_REDIRECT_URI || '',
        scope: 'openid profile email',
      });
      return reply.redirect(`${baseUrl}/oauth/authorize?${params.toString()}`);
    }
  );

  // GET /auth/zenuxs/callback
  app.get(
    '/auth/zenuxs/callback',
    async (request: FastifyRequest, reply: FastifyReply) => {
      const query = (request.query || {}) as { code?: string; id_token?: string; access_token?: string };
      let zenuxsToken = query.id_token || query.access_token || '';
      let zenuxsSub = '';
      let email = '';

      const baseUrl = (config.ZENUXS_ACCOUNT_URL || '').trim().replace(/\/+$/, '');

      if (query.code && baseUrl) {
        const tokenRes = await fetch(`${baseUrl}/oauth/token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            grant_type: 'authorization_code',
            code: query.code,
            client_id: config.ZENUXS_OAUTH_CLIENT_ID || '',
            client_secret: config.ZENUXS_OAUTH_CLIENT_SECRET || '',
            redirect_uri: config.ZENUXS_OAUTH_REDIRECT_URI || '',
          }),
        });
        if (!tokenRes.ok) {
          throw new UnauthorizedError('Failed to exchange Zenuxs OAuth code');
        }
        const tokenData = (await tokenRes.json()) as {
          id_token?: string;
          access_token?: string;
          sub?: string;
          email?: string;
        };
        zenuxsToken = tokenData.id_token || tokenData.access_token || '';
        zenuxsSub = tokenData.sub || '';
        email = tokenData.email || '';
      }

      if (zenuxsToken && (!zenuxsSub || !email)) {
        const parts = zenuxsToken.split('.');
        if (parts.length === 3 && parts[1]) {
          try {
            const payload = JSON.parse(
              Buffer.from(parts[1], 'base64url').toString('utf8')
            ) as { sub?: string; email?: string };
            zenuxsSub = zenuxsSub || payload.sub || '';
            email = email || payload.email || '';
          } catch {
            // Fall through to userinfo lookup
          }
        }
        if ((!zenuxsSub || !email) && baseUrl) {
          const uiRes = await fetch(`${baseUrl}/oauth/userinfo`, {
            headers: { Authorization: `Bearer ${zenuxsToken}` },
          });
          if (uiRes.ok) {
            const ui = (await uiRes.json()) as { sub?: string; id?: string; email?: string };
            zenuxsSub = zenuxsSub || ui.sub || ui.id || '';
            email = email || ui.email || '';
          }
        }
      }

      if (!zenuxsSub || !email) {
        throw new ValidationError('Missing Zenuxs sub or email in OAuth callback');
      }

      const result = await authService.loginWithZenuxsOAuth(
        { zenuxsSub, email },
        {
          userAgent: request.headers['user-agent'],
          ip: request.ip,
        }
      );

      reply.setCookie('nebron_refresh', result.refreshToken, getCookieOptions());
      return reply.status(200).send({
        accessToken: result.accessToken,
        refreshToken: result.refreshToken,
        expiresIn: result.expiresIn,
        zenuxsUserId: result.zenuxsUserId,
      });
    }
  );
}
