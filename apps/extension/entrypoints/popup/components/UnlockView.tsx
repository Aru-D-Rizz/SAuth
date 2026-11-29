import type { WalletPublicSummary } from '@sauth/storage';
import { useState } from 'react';
import { sendVaultRequest } from '../../../lib/messages';

interface UnlockViewProps {
  onUnlocked: (summary: WalletPublicSummary) => void;
}

export function UnlockView({ onUnlocked }: UnlockViewProps) {
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleUnlock(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!password) {
      setError('Enter your vault password.');
      return;
    }

    setBusy(true);
    try {
      const summary = await sendVaultRequest({
        type: 'SAUTH_UNLOCK_WALLET',
        password,
      });
      setPassword('');
      onUnlocked(summary);
    } catch {
      setError('Incorrect vault password.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="card" onSubmit={handleUnlock} style={{ marginTop: 24 }}>
      <h2>Vault Locked</h2>
      <p className="muted">
        Enter your password to decrypt your local identity vault and derive per-site keys.
      </p>

      <div>
        <label className="label" htmlFor="unlock-pass">
          Vault password
        </label>
        <input
          id="unlock-pass"
          type="password"
          className="input"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="Enter password"
          autoFocus
        />
      </div>

      {error && <div className="error-box">{error}</div>}

      <button type="submit" className="btn btn-primary" disabled={busy}>
        {busy ? 'Decrypting...' : 'Unlock SAuth'}
      </button>
    </form>
  );
}
