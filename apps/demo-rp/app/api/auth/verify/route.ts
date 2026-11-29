import { verifySap1Presentation } from '@sauth/sdk/server';
import { NextResponse } from 'next/server';
import { z } from 'zod';
import {
  type DemoSession,
  SESSION_COOKIE_NAME,
  getDemoNonceStore,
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

    const verified = await verifySap1Presentation({
      rawPresentation: body.presentation,
      expectedAudience,
      nonceStore: getDemoNonceStore(),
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
