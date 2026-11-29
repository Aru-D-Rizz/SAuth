import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { InMemoryNonceStore } from '@sauth/sdk/server';
import { z } from 'zod';

export const SESSION_COOKIE_NAME = 'sauth_demo_session';

export const DemoSessionSchema = z.object({
  issuerDid: z.string().min(1),
  audience: z.string().min(1),
  claims: z.record(z.string(), z.string()),
  authenticatedAt: z.number().int().positive(),
  expiresAt: z.number().int().positive(),
});

export type DemoSession = z.infer<typeof DemoSessionSchema>;

const globalState = globalThis as typeof globalThis & {
  __sauthDemoNonceStore?: InMemoryNonceStore;
  __sauthDemoCookieSecret?: Buffer;
};

export function getDemoNonceStore(): InMemoryNonceStore {
  if (!globalState.__sauthDemoNonceStore) {
    globalState.__sauthDemoNonceStore = new InMemoryNonceStore();
  }
  return globalState.__sauthDemoNonceStore;
}

function getCookieSecret(): Buffer {
  if (process.env.SAUTH_DEMO_SESSION_SECRET) {
    return Buffer.from(process.env.SAUTH_DEMO_SESSION_SECRET, 'utf8');
  }
  if (!globalState.__sauthDemoCookieSecret) {
    globalState.__sauthDemoCookieSecret = randomBytes(32);
  }
  return globalState.__sauthDemoCookieSecret;
}

export function signDemoSession(session: DemoSession): string {
  const payload = Buffer.from(JSON.stringify(session), 'utf8').toString('base64url');
  const mac = createHmac('sha256', getCookieSecret()).update(payload).digest('base64url');
  return `${payload}.${mac}`;
}

export function verifyDemoSessionToken(token: string | undefined): DemoSession | null {
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, providedMac] = parts as [string, string];

  const expectedMac = createHmac('sha256', getCookieSecret()).update(payload).digest('base64url');
  const a = Buffer.from(providedMac, 'utf8');
  const b = Buffer.from(expectedMac, 'utf8');
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return null;
  }

  try {
    const parsed = DemoSessionSchema.parse(
      JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')),
    );
    if (Date.now() >= parsed.expiresAt) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function resolveRequestOrigin(request: Request): string {
  const host = request.headers.get('x-forwarded-host') ?? request.headers.get('host');
  const protoHeader = request.headers.get('x-forwarded-proto');
  if (host) {
    const isLocal = host.startsWith('localhost') || host.startsWith('127.0.0.1');
    const proto = protoHeader ?? (isLocal ? 'http' : 'https');
    return `${proto}://${host}`;
  }
  return new URL(request.url).origin;
}
