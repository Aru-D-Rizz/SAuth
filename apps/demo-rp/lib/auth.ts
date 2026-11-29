import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import {
  type AuthChallengeTransaction,
  InMemoryNonceStore,
  type NonceChallengeStore,
} from '@sauth/sdk/server';
import { z } from 'zod';

export const SESSION_COOKIE_NAME = 'sauth_demo_session';
export const CHALLENGE_COOKIE_NAME = 'sauth_demo_challenge';

export const DemoSessionSchema = z.object({
  issuerDid: z.string().min(1),
  audience: z.string().min(1),
  claims: z.record(z.string(), z.string()),
  authenticatedAt: z.number().int().positive(),
  expiresAt: z.number().int().positive(),
});

export type DemoSession = z.infer<typeof DemoSessionSchema>;

const ChallengeCookieSchema = z.object({
  nonce: z.string().min(1),
  audience: z.string().min(1),
  requestedClaims: z.array(z.string()),
  issuedAt: z.number().int().positive(),
  expiresAt: z.number().int().positive(),
});

const globalState = globalThis as typeof globalThis & {
  __sauthDemoNonceStore?: InMemoryNonceStore;
  __sauthDemoConsumedNonces?: Set<string>;
  __sauthDemoCookieSecret?: Buffer;
  __sauthDemoWarnedSecret?: boolean;
};

export function getDemoNonceStore(): InMemoryNonceStore {
  if (!globalState.__sauthDemoNonceStore) {
    globalState.__sauthDemoNonceStore = new InMemoryNonceStore();
  }
  return globalState.__sauthDemoNonceStore;
}

function getConsumedNonces(): Set<string> {
  if (!globalState.__sauthDemoConsumedNonces) {
    globalState.__sauthDemoConsumedNonces = new Set<string>();
  }
  return globalState.__sauthDemoConsumedNonces;
}

function getCookieSecret(): Buffer {
  if (process.env.SAUTH_DEMO_SESSION_SECRET) {
    return Buffer.from(process.env.SAUTH_DEMO_SESSION_SECRET, 'utf8');
  }
  if (process.env.VERCEL && !globalState.__sauthDemoWarnedSecret) {
    globalState.__sauthDemoWarnedSecret = true;
    console.warn(
      '[demo-rp] SAUTH_DEMO_SESSION_SECRET is not set; using ephemeral per-instance secret.',
    );
  }
  if (!globalState.__sauthDemoCookieSecret) {
    globalState.__sauthDemoCookieSecret = randomBytes(32);
  }
  return globalState.__sauthDemoCookieSecret;
}

function signHmacToken(data: unknown): string {
  const payload = Buffer.from(JSON.stringify(data), 'utf8').toString('base64url');
  const mac = createHmac('sha256', getCookieSecret()).update(payload).digest('base64url');
  return `${payload}.${mac}`;
}

function verifyHmacToken(token: string | undefined): unknown | null {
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
    return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')) as unknown;
  } catch {
    return null;
  }
}

export function signDemoSession(session: DemoSession): string {
  return signHmacToken(session);
}

export function verifyDemoSessionToken(token: string | undefined): DemoSession | null {
  const raw = verifyHmacToken(token);
  if (!raw) return null;
  try {
    const parsed = DemoSessionSchema.parse(raw);
    if (Date.now() >= parsed.expiresAt) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function signChallengeCookie(tx: AuthChallengeTransaction): string {
  return signHmacToken({
    nonce: tx.nonce,
    audience: tx.audience,
    requestedClaims: tx.requestedClaims,
    issuedAt: tx.issuedAt,
    expiresAt: tx.expiresAt,
  });
}

export function verifyChallengeCookie(
  token: string | undefined,
): AuthChallengeTransaction | null {
  const raw = verifyHmacToken(token);
  if (!raw) return null;
  try {
    const parsed = ChallengeCookieSchema.parse(raw);
    return { ...parsed, consumed: false };
  } catch {
    return null;
  }
}

/**
 * Hybrid nonce store for Vercel serverless compatibility:
 * prefers in-memory single-use consumption and falls back to the signed HttpOnly challenge cookie
 * when /api/auth/challenge and /api/auth/verify run on separate serverless instances.
 */
export function createServerlessNonceStore(challengeCookieToken: string | undefined): NonceChallengeStore {
  const memoryStore = getDemoNonceStore();
  const consumed = getConsumedNonces();

  return {
    async save(tx) {
      await memoryStore.save(tx);
    },
    async consume(nonce, expectedAudience) {
      if (consumed.has(nonce)) {
        return null;
      }

      const memTx = await memoryStore.consume(nonce, expectedAudience);
      if (memTx) {
        consumed.add(nonce);
        return memTx;
      }

      const cookieTx = verifyChallengeCookie(challengeCookieToken);
      if (!cookieTx || cookieTx.nonce !== nonce || cookieTx.audience !== expectedAudience) {
        return null;
      }

      consumed.add(nonce);
      return { ...cookieTx, consumed: true };
    },
  };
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
