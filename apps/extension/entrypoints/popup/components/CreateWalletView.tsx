import {
  createMnemonic,
  generateStrongPassword,
  pickConfirmationIndices,
  verifyMnemonicConfirmation,
} from '@sauth/crypto';
import type { WalletPublicSummary } from '@sauth/storage';
import { useMemo, useState } from 'react';
import { sendVaultRequest } from '../../../lib/messages';

interface CreateWalletViewProps {
  onComplete: (summary: WalletPublicSummary) => void;
  onCancel: () => void;
}

type Step = 'backup' | 'confirm' | 'password';

export function CreateWalletView({ onComplete, onCancel }: CreateWalletViewProps) {
  const [step, setStep] = useState<Step>('backup');
  const [mnemonic, setMnemonic] = useState<string>(() => createMnemonic(128));
  const [savedConfirmed, setSavedConfirmed] = useState(false);
  const [copied, setCopied] = useState(false);

  const confirmIndices = useMemo(() => pickConfirmationIndices(12, 3), [mnemonic]);
  const [answers, setAnswers] = useState<Record<number, string>>({});

  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const words = useMemo(() => (mnemonic ? mnemonic.split(' ') : []), [mnemonic]);

  async function handleCopy() {
    if (!mnemonic) return;
    await navigator.clipboard.writeText(mnemonic);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  function handleConfirmPhrase() {
    setError(null);
    if (!verifyMnemonicConfirmation(mnemonic, answers)) {
      setError('One or more recovery words do not match. Please double-check your backup.');
      return;
    }
    setStep('password');
  }

  async function handleCreateVault(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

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
        mnemonic,
        password,
      });
      setMnemonic('');
      setPassword('');
      setConfirmPassword('');
      setAnswers({});
      onComplete(summary);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create vault');
    } finally {
      setBusy(false);
    }
  }

  if (step === 'backup') {
    return (
      <div className="card">
        <div className="space-between">
          <h2>Recovery Phrase</h2>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onCancel}>
            Back
          </button>
        </div>
        <p className="muted">
          Write down these 12 words in order. SAuth never sends or stores this phrase on any
          server.
        </p>

        <div className="word-grid">
          {words.map((word, idx) => (
            <div key={idx} className="word-chip">
              <span className="word-idx">{idx + 1}.</span>
              <span>{word}</span>
            </div>
          ))}
        </div>

        <button type="button" className="btn btn-secondary btn-sm" onClick={handleCopy}>
          {copied ? 'Copied to clipboard' : 'Copy recovery phrase'}
        </button>

        <label className="row" style={{ cursor: 'pointer', fontSize: 12 }}>
          <input
            type="checkbox"
            checked={savedConfirmed}
            onChange={(e) => setSavedConfirmed(e.target.checked)}
          />
          <span>I have saved my recovery phrase offline</span>
        </label>

        <button
          type="button"
          className="btn btn-primary"
          disabled={!savedConfirmed}
          onClick={() => setStep('confirm')}
        >
          Continue to verification
        </button>
      </div>
    );
  }

  if (step === 'confirm') {
    return (
      <div className="card">
        <div className="space-between">
          <h2>Verify Recovery Phrase</h2>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => {
              setError(null);
              setStep('backup');
            }}
          >
            Back
          </button>
        </div>
        <p className="muted">Enter the requested words from your backup to confirm.</p>

        {confirmIndices.map((idx) => (
          <div key={idx}>
            <label className="label" htmlFor={`word-${idx}`}>
              Word #{idx + 1}
            </label>
            <input
              id={`word-${idx}`}
              className="input mono"
              autoComplete="off"
              spellCheck={false}
              value={answers[idx] ?? ''}
              onChange={(e) =>
                setAnswers((prev) => ({ ...prev, [idx]: e.target.value }))
              }
              placeholder={`Enter word #${idx + 1}`}
            />
          </div>
        ))}

        {error && <div className="error-box">{error}</div>}

        <button type="button" className="btn btn-primary" onClick={handleConfirmPhrase}>
          Verify words
        </button>
      </div>
    );
  }

  return (
    <form className="card" onSubmit={handleCreateVault}>
      <div className="space-between">
        <h2>Encrypt Local Vault</h2>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          onClick={() => {
            setError(null);
            setStep('confirm');
          }}
        >
          Back
        </button>
      </div>
      <p className="muted">
        Choose an unlock password. Your seed is encrypted locally with Argon2id + AES-256-GCM.
      </p>

      <div>
        <div className="space-between" style={{ marginBottom: 4 }}>
          <label className="label" htmlFor="new-pass" style={{ marginBottom: 0 }}>
            Vault password (min 8 characters)
          </label>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => {
              const pw = generateStrongPassword(20);
              setPassword(pw);
              setConfirmPassword(pw);
              void navigator.clipboard.writeText(pw);
            }}
          >
            Generate &amp; Copy
          </button>
        </div>
        <input
          id="new-pass"
          type="password"
          className="input"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="Enter strong password"
          autoFocus
        />
      </div>

      <div>
        <label className="label" htmlFor="confirm-pass">
          Confirm password
        </label>
        <input
          id="confirm-pass"
          type="password"
          className="input"
          value={confirmPassword}
          onChange={(e) => setConfirmPassword(e.target.value)}
          placeholder="Re-enter password"
        />
      </div>

      {error && <div className="error-box">{error}</div>}

      <button type="submit" className="btn btn-primary" disabled={busy}>
        {busy ? 'Encrypting vault...' : 'Create SAuth Wallet'}
      </button>
    </form>
  );
}
