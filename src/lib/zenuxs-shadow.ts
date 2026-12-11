import crypto from 'node:crypto';

export function signZenuxsServiceHmac(
  secret: string,
  serviceId: string,
  timestamp: string,
  userEmail: string,
  body: string
): string {
  const bodyHash = crypto.createHash('sha256').update(body).digest('hex');
  const canonical = `${serviceId}\n${timestamp}\n${userEmail}\n${bodyHash}`;
  return crypto.createHmac('sha256', secret).update(canonical).digest('hex');
}

export async function createShadowUserInZenuxs(params: {
  email: string;
  name?: string;
  accountUrl?: string;
  hmacSecret?: string;
  fetchImpl?: typeof fetch;
}): Promise<string | null> {
  const accountUrl = (params.accountUrl ?? process.env.ZENUXS_ACCOUNT_URL ?? '').trim().replace(/\/+$/, '');
  const hmacSecret = (params.hmacSecret ?? process.env.ZENUXS_HMAC_SECRET ?? '').trim();
  if (!accountUrl || !hmacSecret) {
    return null;
  }

  const normalizedEmail = params.email.trim().toLowerCase();
  const bodyStr = JSON.stringify({
    email: normalizedEmail,
    name: params.name || normalizedEmail.split('@')[0] || 'Nebron User',
  });
  const timestamp = String(Math.floor(Date.now() / 1000));
  const signature = signZenuxsServiceHmac(
    hmacSecret,
    'nebron',
    timestamp,
    normalizedEmail,
    bodyStr
  );

  const fetchFn = params.fetchImpl ?? fetch;
  try {
    const res = await fetchFn(`${accountUrl}/internal/users/create-shadow`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Zenuxs-Service': 'nebron',
        'X-Zenuxs-Timestamp': timestamp,
        'X-Zenuxs-User': normalizedEmail,
        'X-Zenuxs-Signature': signature,
      },
      body: bodyStr,
    });
    if (!res.ok) {
      return null;
    }
    const data = (await res.json().catch(() => ({}))) as { zenuxsUserId?: string };
    return typeof data.zenuxsUserId === 'string' && data.zenuxsUserId.trim()
      ? data.zenuxsUserId.trim()
      : null;
  } catch {
    return null;
  }
}
