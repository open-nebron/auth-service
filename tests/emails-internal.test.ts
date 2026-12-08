import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { createTestContext, type TestContext } from './test-context.js';

describe('Internal User Emails Lookup (NOTIF-4)', () => {
  let ctx: TestContext;

  beforeAll(async () => {
    ctx = await createTestContext();
  });

  afterAll(async () => {
    await ctx.cleanup();
  });

  beforeEach(async () => {
    await ctx.resetData();
  });

  it('requires internal token and returns emails for requested userIds', async () => {
    const reg = await ctx.app.inject({
      method: 'POST',
      url: '/auth/register',
      payload: {
        email: 'Digest.User@Example.com',
        password: 'SuperStrongPassword123!',
      },
    });
    expect(reg.statusCode).toBe(200);
    const { userId } = reg.json();

    const unauth = await ctx.app.inject({
      method: 'POST',
      url: '/internal/users/emails',
      payload: { userIds: [userId] },
    });
    expect(unauth.statusCode).toBe(403);

    const res = await ctx.app.inject({
      method: 'POST',
      url: '/internal/users/emails',
      headers: { 'x-internal-token': 'test-internal-token' },
      payload: { userIds: [userId, 'not-an-object-id'] },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().users).toEqual([
      {
        userId,
        email: 'digest.user@example.com',
      },
    ]);
  });
});
