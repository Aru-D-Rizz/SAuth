import { isValidMnemonic } from '@sauth/crypto';
import type { WalletPublicSummary } from '@sauth/storage';
import { useState } from 'react';
import { sendVaultRequest } from '../../../lib/messages';

interface ImportWalletViewProps {
  onComplete: (summary: WalletPublicSummary) => void;
  onCancel: () => void;
}

export function ImportWalletView({ onComplete, onCancel }: ImportWalletViewProps) {
  const [phrase, setPhrase] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleRestore(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    if (!isValidMnemonic(phrase)) {
      setError('Invalid 12-word or 24-word BIP-39 recovery phrase.');
      return;
    }
    if (password.length < 8) {
      setError('Password must be at least 8 characters.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setBusy(true);
    try {
      const summary = await sendVaultRequest({
        type: 'SAUTH_CREATE_WALLET',
        mnemonic: phrase,
        password,
      });
      setPhrase('');
      setPassword('');
      setConfirmPassword('');
      onComplete(summary);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to restore wallet');
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="card" onSubmit={handleRestore}>
      <div className="space-between">
        <h2>Restore Wallet</h2>
        <button type="button" className="btn btn-secondary btn-sm" onClick={onCancel}>
          Back
        </button>
      </div>
      <p className="muted">
        Enter your 12-word or 24-word BIP-39 recovery phrase to deterministically restore your
        identities.
      </p>

      <div>
        <label className="label" htmlFor="restore-phrase">
          Recovery phrase
        </label>
        <textarea
          id="restore-phrase"
          className="textarea"
          spellCheck={false}
          value={phrase}
          onChange={(e) => setPhrase(e.target.value)}
          placeholder="word1 word2 word3 ..."
        />
      </div>

      <div>
        <label className="label" htmlFor="restore-pass">
          New vault password (min 8 chars)
        </label>
        <input
          id="restore-pass"
          type="password"
          className="input"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </div>

      <div>
        <label className="label" htmlFor="restore-confirm">
          Confirm password
        </label>
        <input
          id="restore-confirm"
          type="password"
          className="input"
          value={confirmPassword}
          onChange={(e) => setConfirmPassword(e.target.value)}
        />
      </div>

      {error && <div className="error-box">{error}</div>}

      <button type="submit" className="btn btn-primary" disabled={busy}>
        {busy ? 'Restoring & encrypting...' : 'Restore Wallet'}
      </button>
    </form>
  );
}
