'use client';

import Link from 'next/link';
import { useState } from 'react';

export default function LegacySignupPage() {
  const [mode, setMode] = useState<'signup' | 'login'>('signup');
  const [fullName, setFullName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitted, setSubmitted] = useState<string | null>(null);

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitted(
      mode === 'signup'
        ? `Simulated legacy signup for ${email || username || 'user'} (password length: ${password.length})`
        : `Simulated legacy login for ${email || username || 'user'} (password length: ${password.length})`,
    );
  }

  return (
    <main className="flex min-h-screen flex-col items-center justify-center bg-slate-950 px-6 py-12 text-slate-100">
      <div className="w-full max-w-md space-y-5">
        <div className="flex items-center justify-between">
          <div>
            <span className="inline-flex rounded-full border border-amber-500/30 bg-amber-500/10 px-3 py-1 text-xs font-semibold text-amber-300">
              Non-SAuth Legacy Form Playground
            </span>
            <h1 className="mt-2 text-2xl font-bold">
              {mode === 'signup' ? 'Create Legacy Account' : 'Legacy Sign In'}
            </h1>
          </div>
          <Link
            href="/"
            className="text-xs font-medium text-indigo-400 hover:text-indigo-300"
          >
            ← SAuth Login
          </Link>
        </div>

        <p className="text-xs text-slate-400">
          Use the <strong>Fill with SAuth</strong> button injected by the extension near the
          password field to test user-approved form autofill and unique site-password generation.
        </p>

        <div className="grid grid-cols-2 gap-2 rounded-xl border border-slate-800 bg-slate-900 p-1">
          <button
            type="button"
            onClick={() => {
              setMode('signup');
              setSubmitted(null);
            }}
            className={`rounded-lg py-1.5 text-xs font-semibold ${
              mode === 'signup' ? 'bg-indigo-600 text-white' : 'text-slate-400'
            }`}
          >
            Signup Form
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('login');
              setSubmitted(null);
            }}
            className={`rounded-lg py-1.5 text-xs font-semibold ${
              mode === 'login' ? 'bg-indigo-600 text-white' : 'text-slate-400'
            }`}
          >
            Login Form
          </button>
        </div>

        <form
          onSubmit={handleSubmit}
          className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/90 p-6 shadow-xl"
        >
          {mode === 'signup' && (
            <>
              <div>
                <label className="mb-1 block text-xs text-slate-400" htmlFor="legacy-fullname">
                  Full Name
                </label>
                <input
                  id="legacy-fullname"
                  name="full_name"
                  autoComplete="name"
                  placeholder="Aldrid Ferns"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none focus:border-indigo-500"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs text-slate-400" htmlFor="legacy-username">
                  Username
                </label>
                <input
                  id="legacy-username"
                  name="username"
                  autoComplete="username"
                  placeholder="aldrid"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none focus:border-indigo-500"
                />
              </div>
            </>
          )}

          <div>
            <label className="mb-1 block text-xs text-slate-400" htmlFor="legacy-email">
              Email
            </label>
            <input
              id="legacy-email"
              type="email"
              name="email"
              autoComplete="email"
              placeholder="user@example.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none focus:border-indigo-500"
            />
          </div>

          <div>
            <label className="mb-1 block text-xs text-slate-400" htmlFor="legacy-password">
              Password
            </label>
            <input
              id="legacy-password"
              type="password"
              name="password"
              autoComplete={mode === 'signup' ? 'new-password' : 'current-password'}
              placeholder="••••••••••••"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none focus:border-indigo-500"
            />
          </div>

          {mode === 'signup' && (
            <div>
              <label className="mb-1 block text-xs text-slate-400" htmlFor="legacy-confirm">
                Confirm Password
              </label>
              <input
                id="legacy-confirm"
                type="password"
                name="confirm_password"
                autoComplete="new-password"
                placeholder="••••••••••••"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 outline-none focus:border-indigo-500"
              />
            </div>
          )}

          {submitted && (
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300">
              {submitted}
            </div>
          )}

          <button
            type="submit"
            className="w-full rounded-xl bg-slate-800 px-4 py-2.5 text-sm font-semibold text-slate-100 transition hover:bg-slate-700"
          >
            {mode === 'signup' ? 'Test Submit Signup' : 'Test Submit Login'}
          </button>
        </form>
      </div>
    </main>
  );
}
