import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import http from 'node:http';
import crypto from 'node:crypto';
import * as jose from 'jose';
import { createTestContext, TestContext } from './test-context.js';

describe('Shadow Account Collision & Quota Hijacking Prevention', () => {
  let ctx: TestContext;
  let mockZenuxsServer: http.Server;
  let mockZenuxsUrl = '';
  const hmacSecret = 'test-zenuxs-hmac-secret';

  const shadowUsers = new Map<string, string>(); // email -> zenuxsUserId

  beforeAll(async () => {
    mockZenuxsServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += chunk;
      });
      req.on('end', () => {
        const serviceId = String(req.headers['x-zenuxs-service'] || '');
        const ts = String(req.headers['x-zenuxs-timestamp'] || '');
        const userHeader = String(req.headers['x-zenuxs-user'] || '');
        const sig = String(req.headers['x-zenuxs-signature'] || '');
        const bodyHash = crypto.createHash('sha256').update(body || '{}').digest('hex');
        const expected = crypto
          .createHmac('sha256', hmacSecret)
          .update(`${serviceId}\n${ts}\n${userHeader}\n${bodyHash}`)
          .digest('hex');

        if (!ts || sig !== expected) {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_service_signature' }));
          return;
        }

        if (req.url === '/internal/users/create-shadow' && req.method === 'POST') {
          const parsed = JSON.parse(body);
          const email = String(parsed.email).toLowerCase();
          if (shadowUsers.has(email)) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(
              JSON.stringify({
                status: 'exists',
                zenuxsUserId: shadowUsers.get(email),
                requiresVerification: true,
              })
            );
            return;
          }
          const newId = `68f1c2a4b5d6e7f809${String(shadowUsers.size + 100000).slice(0, 6)}`;
          shadowUsers.set(email, newId);
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ status: 'created', zenuxsUserId: newId }));
          return;
        }

        res.writeHead(404);
        res.end();
      });
    });

    await new Promise<void>((resolve) => mockZenuxsServer.listen(0, '127.0.0.1', resolve));
    const addr = mockZenuxsServer.address() as { port: number };
    mockZenuxsUrl = `http://127.0.0.1:${addr.port}`;

    process.env.ZENUXS_ACCOUNT_URL = mockZenuxsUrl;
    process.env.ZENUXS_HMAC_SECRET = hmacSecret;

    ctx = await createTestContext();
  });

  afterAll(async () => {
    delete process.env.ZENUXS_ACCOUNT_URL;
    delete process.env.ZENUXS_HMAC_SECRET;
    await ctx.cleanup();
    await new Promise<void>((resolve) => mockZenuxsServer.close(() => resolve()));
  });

  beforeEach(async () => {
    shadowUsers.clear();
    await ctx.resetData();
  });

  it('creates shadow user on register, rejects collision with 409 email_exists_on_zenuxs, and merges via OAuth callback', async () => {
    // 1. Sign up on Nebron with test@example.com -> creates Zenuxs shadow account
    const reg1 = await ctx.app.inject({
      method: 'POST',
      url: '/auth/register',
      payload: { email: 'test@example.com', password: 'Password123!' },
    });
    expect(reg1.statusCode).toBe(200);
    const { userId: nebronUserId } = reg1.json();

    const stored1 = await ctx.db.users.findOne({ email: 'test@example.com' });
    expect(stored1?.zenuxsUserId).toBe(shadowUsers.get('test@example.com'));

    // 2. If email exists on Zenuxs (e.g. user deleted from Nebron or registered on Zenuxs directly),
    //    register must reject with 409 email_exists_on_zenuxs and NOT create a Nebron user.
    await ctx.db.users.deleteOne({ email: 'test@example.com' });
    const regCollision = await ctx.app.inject({
      method: 'POST',
      url: '/auth/register',
      payload: { email: 'test@example.com', password: 'DifferentPassword123!' },
    });
    expect(regCollision.statusCode).toBe(409);
    expect(regCollision.json()).toEqual({
      error: 'email_exists_on_zenuxs',
      message:
        'This email is already linked to a Zenuxs account. Please log in with Zenuxs to verify ownership.',
      action: 'oauth_required',
    });
    const shouldNotExist = await ctx.db.users.findOne({ email: 'test@example.com' });
    expect(shouldNotExist).toBeNull();

    // 3. Re-insert legacy Nebron user with zenuxsUserId: null, then log in via Zenuxs OAuth callback
    await ctx.db.users.insertOne({
      _id: stored1!._id,
      email: 'test@example.com',
      passwordHash: stored1!.passwordHash,
      emailVerified: true,
      status: 'active',
      zenuxsUserId: null,
      createdAt: new Date(),
      updatedAt: new Date(),
      lastLoginAt: null,
    });

    const zenuxsSub = shadowUsers.get('test@example.com')!;
    const mockIdToken = `${Buffer.from(JSON.stringify({ alg: 'none' })).toString('base64url')}.${Buffer.from(
      JSON.stringify({ sub: zenuxsSub, email: 'test@example.com' })
    ).toString('base64url')}.sig`;

    const oauthRes = await ctx.app.inject({
      method: 'GET',
      url: `/auth/zenuxs/callback?id_token=${encodeURIComponent(mockIdToken)}`,
    });
    expect(oauthRes.statusCode).toBe(200);
    const oauthBody = oauthRes.json();
    expect(oauthBody.zenuxsUserId).toBe(zenuxsSub);

    const decoded = jose.decodeJwt(oauthBody.accessToken);
    expect(decoded.sub).toBe(nebronUserId);
    expect(decoded.zenuxsUserId).toBe(zenuxsSub);

    // Must not create a duplicate Nebron user
    const count = await ctx.db.users.countDocuments({ email: 'test@example.com' });
    expect(count).toBe(1);

    // 4. Attempting OAuth with a DIFFERENT zenuxsSub for the same email must return 409 zenuxs_linked_elsewhere
    const wrongSubToken = `${Buffer.from(JSON.stringify({ alg: 'none' })).toString('base64url')}.${Buffer.from(
      JSON.stringify({ sub: '68f999999999999999999999', email: 'test@example.com' })
    ).toString('base64url')}.sig`;

    const conflictRes = await ctx.app.inject({
      method: 'GET',
      url: `/auth/zenuxs/callback?id_token=${encodeURIComponent(wrongSubToken)}`,
    });
    expect(conflictRes.statusCode).toBe(409);
    expect(conflictRes.json().error).toBe('zenuxs_linked_elsewhere');
  });
});
