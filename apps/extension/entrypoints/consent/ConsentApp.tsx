import { useCallback, useEffect, useState } from 'react';
import {
  type ConsentDecisionView,
  type ConsentSessionView,
  sendVaultRequest,
} from '../../lib/messages';

export function ConsentApp() {
  const [requestId] = useState(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get('requestId') ?? '';
  });
  const [session, setSession] = useState<ConsentSessionView | null>(null);
  const [selectedClaims, setSelectedClaims] = useState<Record<string, boolean>>({});
  const [persistent, setPersistent] = useState(false);
  const [result, setResult] = useState<ConsentDecisionView | null>(null);
  const [walletLocked, setWalletLocked] = useState(false);
  const [unlockPassword, setUnlockPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadConsent = useCallback(
    async (profileId?: string) => {
      if (!requestId) {
        setError('Missing consent request ID.');
        return;
      }
      setError(null);
      try {
        const data = await sendVaultRequest<ConsentSessionView>({
          type: 'SAUTH_GET_CONSENT_SESSION',
          requestId,
          profileId,
        });
        setWalletLocked(false);
        setSession(data);
        setPersistent(data.persistentRecommended);
        const initial: Record<string, boolean> = {};
        for (const row of data.claimRows) {
          initial[row.key] = row.defaultSelected;
        }
        setSelectedClaims(initial);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Unable to load consent request';
        if (msg === 'WALLET_LOCKED') {
          setWalletLocked(true);
        } else {
          setError(msg);
        }
      }
    },
    [requestId],
  );

  useEffect(() => {
    void loadConsent();
  }, [loadConsent]);

  async function handleUnlockAndLoad(e: React.FormEvent) {
    e.preventDefault();
    if (!unlockPassword) {
      setError('Enter your vault password.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await sendVaultRequest({ type: 'SAUTH_UNLOCK_WALLET', password: unlockPassword });
      setUnlockPassword('');
      await loadConsent();
    } catch {
      setError('Incorrect vault password.');
    } finally {
      setBusy(false);
    }
  }

  async function handleDecision(decision: 'approved' | 'rejected') {
    if (!session) return;
    setBusy(true);
    setError(null);
    try {
      const approvedClaims =
        decision === 'approved'
          ? session.claimRows
              .filter((r) => r.available && selectedClaims[r.key])
              .map((r) => r.key)
          : [];
      const res = await sendVaultRequest<ConsentDecisionView>({
        type: 'SAUTH_SUBMIT_CONSENT',
        requestId: session.requestId,
        profileId: session.selectedProfileId,
        approvedClaims,
        persistent: decision === 'approved' ? persistent : false,
        decision,
      });
      if (res.isLiveAuthRequest) {
        window.close();
      }
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to submit decision');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="sauth-shell">
      <header className="sauth-header">
        <div className="sauth-brand">
          <div className="sauth-logo-dot">S</div>
          <span>SAuth Consent</span>
        </div>
        <span className="badge">Isolated</span>
      </header>

      {error && <div className="error-box">{error}</div>}

      {walletLocked && (
        <form className="card" onSubmit={handleUnlockAndLoad}>
          <h2>Unlock SAuth</h2>
          <p className="muted">Unlock your vault to review this website authentication request.</p>
          <input
            type="password"
            className="input"
            value={unlockPassword}
            onChange={(e) => setUnlockPassword(e.target.value)}
            placeholder="Vault password"
            autoFocus
          />
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Unlocking...' : 'Unlock & Review'}
          </button>
        </form>
      )}

      {result && (
        <div className="card">
          <h2>{result.decision === 'approved' ? 'Disclosure Approved' : 'Request Rejected'}</h2>
          <p className="muted">Origin: {result.canonicalOrigin}</p>
          {result.decision === 'approved' ? (
            <div className="mono" style={{ wordBreak: 'break-all' }}>
              Disclosed: {JSON.stringify(result.disclosedClaims)}
            </div>
          ) : (
            <p className="muted">No claims or keys were shared with this website.</p>
          )}
          <button type="button" className="btn btn-primary" onClick={() => window.close()}>
            Close Window
          </button>
        </div>
      )}

      {!walletLocked && !result && session && (
        <>
          <div className="card">
            <div className="muted">Requesting origin</div>
            <div style={{ fontSize: 15, fontWeight: 700, wordBreak: 'break-all' }}>
              {session.canonicalOrigin}
            </div>
            <div className="muted mono" style={{ wordBreak: 'break-all' }}>
              Site DID: {session.originDid}
            </div>
          </div>

          <div className="card">
            <label className="label" htmlFor="consent-profile">
              Identity profile
            </label>
            <select
              id="consent-profile"
              className="select"
              value={session.selectedProfileId}
              onChange={(e) => void loadConsent(e.target.value)}
            >
              {session.profiles.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.kind})
                </option>
              ))}
            </select>
          </div>

          <div className="card">
            <h2>Requested Claims</h2>
            <p className="muted">
              Select only the attributes you want to disclose to {session.canonicalOrigin}.
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {session.claimRows.map((row) => (
                <label
                  key={row.key}
                  className="profile-item"
                  style={{
                    cursor: row.available ? 'pointer' : 'not-allowed',
                    opacity: row.available ? 1 : 0.55,
                  }}
                >
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontWeight: 600 }}>{row.label}</div>
                    <div className="muted mono" style={{ wordBreak: 'break-all' }}>
                      {row.available ? row.value : 'Not set in this profile'}
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    disabled={!row.available}
                    checked={Boolean(row.available && selectedClaims[row.key])}
                    onChange={(e) =>
                      setSelectedClaims((prev) => ({ ...prev, [row.key]: e.target.checked }))
                    }
                  />
                </label>
              ))}
            </div>

            <label className="row" style={{ cursor: 'pointer', fontSize: 12, marginTop: 4 }}>
              <input
                type="checkbox"
                checked={persistent}
                onChange={(e) => setPersistent(e.target.checked)}
              />
              <span>Remember this profile &amp; claim selection for this origin</span>
            </label>
          </div>

          <div className="row">
            <button
              type="button"
              className="btn btn-secondary"
              style={{ flex: 1 }}
              disabled={busy}
              onClick={() => void handleDecision('rejected')}
            >
              Reject
            </button>
            <button
              type="button"
              className="btn btn-primary"
              style={{ flex: 1 }}
              disabled={busy}
              onClick={() => void handleDecision('approved')}
            >
              Approve
            </button>
          </div>
        </>
      )}
    </div>
  );
}
