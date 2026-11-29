'use client';

import { SAuthClient, type Sap1AuthRequest } from '@sauth/sdk';
import Link from 'next/link';
import { useEffect, useState } from 'react';

interface DemoSessionView {
  issuerDid: string;
  audience: string;
  claims: Record<string, string>;
  authenticatedAt: number;
  expiresAt: number;
}

const REQUESTABLE_CLAIMS = [
  { key: 'username', label: 'Username' },
  { key: 'email', label: 'Email' },
  { key: 'full_name', label: 'Full Name' },
  { key: 'profile_picture', label: 'Profile Picture URL' },
] as const;

export function SAuthDemoClient() {
  const [extensionDetected, setExtensionDetected] = useState<boolean | null>(null);
  const [selectedClaims, setSelectedClaims] = useState<string[]>([
    'username',
    'email',
    'full_name',
  ]);
  const [session, setSession] = useState<DemoSessionView | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    async function init() {
      try {
        const res = await fetch('/api/auth/session');
        if (res.ok) {
          const data = (await res.json()) as { session: DemoSessionView | null };
          if (active && data.session) setSession(data.session);
        }
      } catch {
        // ignore initial session check errors
      }

      try {
        const client = new SAuthClient();
        const available = await client.isExtensionAvailable(800);
        if (active) setExtensionDetected(available);
      } catch {
        if (active) setExtensionDetected(false);
      }
    }
    void init();
    return () => {
      active = false;
    };
  }, []);

  function toggleClaim(key: string) {
    setSelectedClaims((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key],
    );
  }

  async function handleContinueWithSAuth() {
    setBusy(true);
    setError(null);
    setStatus('Requesting one-time SAP-1 challenge from backend...');

    try {
      const challengeRes = await fetch('/api/auth/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ requestedClaims: selectedClaims }),
      });
      const challengeData = (await challengeRes.json()) as {
        request?: Sap1AuthRequest;
        error?: string;
      };
      if (!challengeRes.ok || !challengeData.request) {
        throw new Error(challengeData.error ?? 'Failed to issue SAP-1 challenge');
      }

      setStatus('Waiting for your approval in the SAuth extension...');
      const client = new SAuthClient();
      const presentation = await client.authenticate(challengeData.request);

      setStatus('Verifying Ed25519 signature & nonce on backend...');
      const verifyRes = await fetch('/api/auth/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ presentation }),
      });
      const verifyData = (await verifyRes.json()) as {
        session?: DemoSessionView;
        error?: string;
      };
      if (!verifyRes.ok || !verifyData.session) {
        throw new Error(verifyData.error ?? 'Backend verification failed');
      }

      setSession(verifyData.session);
      setStatus(null);
    } catch (err) {
      setStatus(null);
      setError(err instanceof Error ? err.message : 'SAuth sign-in failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    await fetch('/api/auth/logout', { method: 'POST' });
    setSession(null);
  }

  return (
    <div className="mx-auto flex w-full max-w-2xl flex-col gap-6 px-6 py-14">
      <div className="flex items-center justify-between">
        <div>
          <span className="inline-flex items-center rounded-full border border-indigo-500/30 bg-indigo-500/10 px-3 py-1 text-xs font-semibold text-indigo-300">
            SAP-1 Relying Party Demo
          </span>
          <h1 className="mt-3 text-3xl font-bold tracking-tight text-slate-50">
            Continue with SAuth
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Passwordless, origin-bound authentication with user-approved selective disclosure.
          </p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs">
          {extensionDetected === null && (
            <span className="text-slate-400">Detecting extension...</span>
          )}
          {extensionDetected === true && (
            <span className="font-medium text-emerald-400">● SAuth Extension Ready</span>
          )}
          {extensionDetected === false && (
            <span className="font-medium text-amber-400">○ Extension Not Detected</span>
          )}
        </div>
      </div>

      {session ? (
        <div className="rounded-2xl border border-emerald-500/30 bg-slate-900/90 p-6 shadow-xl">
          <div className="flex items-center justify-between">
            <div>
              <span className="text-xs font-semibold uppercase tracking-wider text-emerald-400">
                Authenticated Session (HttpOnly Cookie)
              </span>
              <h2 className="mt-1 text-xl font-semibold text-white">Welcome via SAuth</h2>
            </div>
            <button
              type="button"
              onClick={() => void handleLogout()}
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:bg-slate-700"
            >
              Sign out
            </button>
          </div>

          <div className="mt-5 space-y-3 text-sm">
            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
              <div className="text-xs text-slate-400">Per-Origin Unlinkable Identity DID</div>
              <div className="mt-1 break-all font-mono text-xs text-indigo-300">
                {session.issuerDid}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
              <div className="text-xs text-slate-400">Audience</div>
              <div className="mt-1 font-mono text-xs text-slate-200">{session.audience}</div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
              <div className="text-xs text-slate-400">Disclosed Claims</div>
              {Object.keys(session.claims).length === 0 ? (
                <div className="mt-1 text-xs text-slate-500">
                  Anonymous login — zero personal claims disclosed.
                </div>
              ) : (
                <dl className="mt-2 grid grid-cols-1 gap-2">
                  {Object.entries(session.claims).map(([k, v]) => (
                    <div key={k} className="flex items-center justify-between gap-4 text-xs">
                      <dt className="font-mono text-slate-400">{k}</dt>
                      <dd className="break-all font-medium text-slate-100">
                        {k === 'profile_picture' ? (
                          <img
                            src={v}
                            alt="Disclosed profile avatar"
                            className="h-10 w-10 rounded-full border border-slate-700 object-cover"
                          />
                        ) : (
                          v
                        )}
                      </dd>
                    </div>
                  ))}
                </dl>
              )}
            </div>
          </div>
        </div>
      ) : (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/90 p-6 shadow-xl">
          <h2 className="text-base font-semibold text-slate-100">
            Claims requested by this website
          </h2>
          <p className="mt-1 text-xs text-slate-400">
            Toggle what the relying party asks for; you decide which fields to share in SAuth.
          </p>

          <div className="mt-4 grid grid-cols-2 gap-2.5">
            {REQUESTABLE_CLAIMS.map((claim) => {
              const checked = selectedClaims.includes(claim.key);
              return (
                <label
                  key={claim.key}
                  className="flex cursor-pointer items-center justify-between rounded-xl border border-slate-800 bg-slate-950/50 px-3.5 py-2.5 text-sm text-slate-200 hover:border-slate-700"
                >
                  <span>{claim.label}</span>
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggleClaim(claim.key)}
                    className="h-4 w-4 accent-indigo-500"
                  />
                </label>
              );
            })}
          </div>

          {status && (
            <div className="mt-4 rounded-xl border border-indigo-500/30 bg-indigo-500/10 px-4 py-2.5 text-xs text-indigo-200">
              {status}
            </div>
          )}

          {error && (
            <div className="mt-4 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
              {error}
            </div>
          )}

          <button
            type="button"
            disabled={busy}
            onClick={() => void handleContinueWithSAuth()}
            className="mt-5 flex w-full items-center justify-center gap-2.5 rounded-xl bg-indigo-600 px-5 py-3 text-sm font-semibold text-white transition hover:bg-indigo-500 disabled:opacity-50"
          >
            <span className="inline-flex h-5 w-5 items-center justify-center rounded-md bg-white/15 text-xs font-bold">
              S
            </span>
            {busy ? 'Authenticating with SAuth...' : 'Continue with SAuth'}
          </button>

          <div className="mt-4 border-t border-slate-800 pt-3 text-center text-xs text-slate-400">
            Testing non-SAuth legacy form autofill?{' '}
            <Link href="/legacy-signup" className="font-medium text-indigo-400 hover:text-indigo-300">
              Open Legacy Signup/Login Playground →
            </Link>
          </div>
        </div>
      )}
    </div>
  );
}
