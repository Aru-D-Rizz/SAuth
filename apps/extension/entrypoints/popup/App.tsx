import type { WalletPublicSummary } from '@sauth/storage';
import { useEffect, useState } from 'react';
import { sendVaultRequest } from '../../lib/messages';
import { CreateWalletView } from './components/CreateWalletView';
import { DashboardView } from './components/DashboardView';
import { ImportWalletView } from './components/ImportWalletView';
import { UnlockView } from './components/UnlockView';

type OnboardingMode = 'welcome' | 'create' | 'import';

export function App() {
  const [summary, setSummary] = useState<WalletPublicSummary | null>(null);
  const [mode, setMode] = useState<OnboardingMode>('welcome');
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void sendVaultRequest({ type: 'SAUTH_GET_STATUS' })
      .then((data) => setSummary(data))
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load wallet'));
  }, []);

  async function handleLock() {
    const locked = await sendVaultRequest({ type: 'SAUTH_LOCK_WALLET' });
    setSummary(locked);
  }

  return (
    <div className="sauth-shell">
      <header className="sauth-header">
        <div className="sauth-brand">
          <div className="sauth-logo-dot">S</div>
          <span>SAuth</span>
        </div>
        {summary?.unlocked && (
          <button type="button" className="btn btn-secondary btn-sm" onClick={handleLock}>
            Lock
          </button>
        )}
      </header>

      {error && <div className="error-box">{error}</div>}

      {!summary && !error && (
        <div className="card">
          <p className="muted">Loading SAuth vault...</p>
        </div>
      )}

      {summary && !summary.initialized && mode === 'welcome' && (
        <div className="card" style={{ marginTop: 16 }}>
          <h2>Your identity. Your keys.</h2>
          <p className="muted">
            Create a local-first self-sovereign identity wallet with unlinkable per-website keys
            and selective disclosure.
          </p>
          <button type="button" className="btn btn-primary" onClick={() => setMode('create')}>
            Create New Wallet
          </button>
          <button type="button" className="btn btn-secondary" onClick={() => setMode('import')}>
            Import Recovery Phrase
          </button>
        </div>
      )}

      {summary && !summary.initialized && mode === 'create' && (
        <CreateWalletView
          onComplete={(next) => {
            setSummary(next);
            setMode('welcome');
          }}
          onCancel={() => setMode('welcome')}
        />
      )}

      {summary && !summary.initialized && mode === 'import' && (
        <ImportWalletView
          onComplete={(next) => {
            setSummary(next);
            setMode('welcome');
          }}
          onCancel={() => setMode('welcome')}
        />
      )}

      {summary && summary.initialized && !summary.unlocked && (
        <UnlockView onUnlocked={(next) => setSummary(next)} />
      )}

      {summary && summary.initialized && summary.unlocked && (
        <DashboardView summary={summary} onUpdate={(next) => setSummary(next)} />
      )}
    </div>
  );
}

export default App;
