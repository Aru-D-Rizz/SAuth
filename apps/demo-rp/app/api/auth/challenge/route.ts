import { createAuthRequest } from '@sauth/sdk/server';
import { NextResponse } from 'next/server';
import { z } from 'zod';
import { getDemoNonceStore, resolveRequestOrigin } from '@/lib/auth';

const ChallengeBodySchema = z.object({
  requestedClaims: z.array(z.string().min(1)).max(16).optional(),
});

export async function POST(request: Request) {
  try {
    const rawBody = await request.json().catch(() => ({}));
    const body = ChallengeBodySchema.parse(rawBody);
    const origin = resolveRequestOrigin(request);

    const { request: sap1Request, transaction } = createAuthRequest({
      origin,
      requestedClaims: body.requestedClaims ?? ['username', 'email', 'full_name'],
      ttlSeconds: 300,
    });

    await getDemoNonceStore().save(transaction);
    return NextResponse.json({ request: sap1Request });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Failed to create challenge';
    return NextResponse.json({ error: message }, { status: 400 });
  }
}
