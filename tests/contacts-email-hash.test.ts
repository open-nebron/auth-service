import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { ObjectId } from 'mongodb';
import { hashContactIdentifier } from '../src/lib/crypto.js';
import { createTestContext, type TestContext } from './test-context.js';

describe('V6-4 Auth Email Hash & Internal Lookup', () => {
  let ctx: TestContext;
  const SALT = 'test-contact-hash-salt';

  beforeAll(async () => {
    ctx = await createTestContext();
  });

  afterAll(async () => {
    await ctx.cleanup();
  });

  beforeEach(async () => {
    await ctx.resetData();
  });

  it('populates email_hash on user registration and rejects unauthenticated internal calls', async () => {
    const regRes = await ctx.app.inject({
      method: 'POST',
      url: '/auth/register',
      payload: {
        email: 'Alice.Contact@Example.com',
        password: 'SuperStrongPassword123!',
      },
    });
    expect(regRes.statusCode).toBe(200);
    const { userId } = regRes.json();

    const userDoc = await ctx.db.users.findOne({ _id: new ObjectId(userId) });
    expect(userDoc?.email).toBe('alice.contact@example.com');
    expect(userDoc?.email_hash).toBe(hashContactIdentifier('alice.contact@example.com', SALT));

    const unauthorized = await ctx.app.inject({
      method: 'POST',
      url: '/internal/users/by-email-hash',
      payload: { hashes: [userDoc!.email_hash] },
    });
    expect(unauthorized.statusCode).toBe(403);

    const lookupRes = await ctx.app.inject({
      method: 'POST',
      url: '/internal/users/by-email-hash',
      headers: { 'x-internal-token': 'test-internal-token' },
      payload: {
        hashes: [
          hashContactIdentifier('alice.contact@example.com', SALT),
          hashContactIdentifier('unknown@example.com', SALT),
        ],
      },
    });
    expect(lookupRes.statusCode).toBe(200);
    const { users } = lookupRes.json();
    expect(users).toHaveLength(1);
    expect(users[0].userId).toBe(userId);
    expect(users[0].emailHash).toBe(userDoc!.email_hash);
  });

  it('backfills email_hash for legacy users cleanly and idempotently', async () => {
    const legacyId = new ObjectId();
    const now = new Date();
    await ctx.db.users.insertOne({
      _id: legacyId,
      email: 'legacy@example.com',
      passwordHash: 'argon2-placeholder',
      emailVerified: true,
      status: 'active',
      createdAt: now,
      updatedAt: now,
      lastLoginAt: null,
    });

    const updated = await ctx.db.backfillEmailHashes(SALT);
    expect(updated).toBe(1);

    const secondPass = await ctx.db.backfillEmailHashes(SALT);
    expect(secondPass).toBe(0);

    const legacyAfter = await ctx.db.users.findOne({ _id: legacyId });
    expect(legacyAfter?.email_hash).toBe(hashContactIdentifier('legacy@example.com', SALT));

    const res = await ctx.app.inject({
      method: 'POST',
      url: '/internal/users/by-email-hash',
      headers: { 'x-internal-token': 'test-internal-token' },
      payload: { hashes: [hashContactIdentifier('legacy@example.com', SALT)] },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().users).toHaveLength(1);
    expect(res.json().users[0].userId).toBe(legacyId.toString());
  });
});
