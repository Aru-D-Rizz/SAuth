import { verifySap1Presentation } from '@sauth/sdk/server';
import { cookies } from 'next/headers';
import { NextResponse } from 'next/server';
import { z } from 'zod';
import {
  CHALLENGE_COOKIE_NAME,
  type DemoSession,
  SESSION_COOKIE_NAME,
  createServerlessNonceStore,
  resolveRequestOrigin,
  signDemoSession,
} from '@/lib/auth';

const VerifyBodySchema = z.object({
  presentation: z.unknown(),
});

export async function POST(request: Request) {
  try {
    const rawBody = await request.json();
    const body = VerifyBodySchema.parse(rawBody);
    const expectedAudience = resolveRequestOrigin(request);
    const cookieStore = await cookies();
    const challengeToken = cookieStore.get(CHALLENGE_COOKIE_NAME)?.value;

    const verified = await verifySap1Presentation({
      rawPresentation: body.presentation,
      expectedAudience,
      nonceStore: createServerlessNonceStore(challengeToken),
    });

    const nowMs = Date.now();
    const session: DemoSession = {
      issuerDid: verified.issuerDid,
      audience: verified.audience,
      claims: verified.claims,
      authenticatedAt: nowMs,
      expiresAt: nowMs + 60 * 60 * 1000, // 1 hour
    };

    const token = signDemoSession(session);
    const response = NextResponse.json({ session });
    response.cookies.delete({ name: CHALLENGE_COOKIE_NAME, path: '/api/auth/verify' });
    response.cookies.set(SESSION_COOKIE_NAME, token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: expectedAudience.startsWith('https://'),
      path: '/',
      maxAge: 3600,
    });
    return response;
  } catch (error) {
    const message = error instanceof Error ? error.message : 'SAP-1 verification failed';
    return NextResponse.json({ error: message }, { status: 401 });
  }
}
