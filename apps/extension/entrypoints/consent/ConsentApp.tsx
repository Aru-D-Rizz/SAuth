import type { AutofillFieldName } from '@sauth/storage';
import { useCallback, useEffect, useState } from 'react';
import {
  type AutofillSessionView,
  type ConsentDecisionView,
  type ConsentSessionView,
  sendVaultRequest,
} from '../../lib/messages';

const AUTOFILL_LABELS: Record<AutofillFieldName, string> = {
  full_name: 'Full Name',
  username: 'Username',
  email: 'Email',
  password: 'Site Password',
};

export function ConsentApp() {
  const [mode] = useState(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get('mode') === 'autofill' ? 'autofill' : 'consent';
  });
  const [requestId] = useState(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get('requestId') ?? '';
  });

  const [session, setSession] = useState<ConsentSessionView | null>(null);
  const [selectedClaims, setSelectedClaims] = useState<Record<string, boolean>>({});
  const [persistent, setPersistent] = useState(false);
  const [result, setResult] = useState<ConsentDecisionView | null>(null);

  const [autofillSession, setAutofillSession] = useState<AutofillSessionView | null>(null);
  const [autofillSelected, setAutofillSelected] = useState<Record<AutofillFieldName, boolean>>({
    full_name: true,
    username: true,
    email: true,
    password: true,
  });
  const [generateNewPassword, setGenerateNewPassword] = useState(false);

  const [walletLocked, setWalletLocked] = useState(false);
  const [unlockPassword, setUnlockPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadSession = useCallback(
    async (profileId?: string) => {
      if (!requestId) {
        setError('Missing request ID.');
        return;
      }
      setError(null);
      try {
        if (mode === 'autofill') {
          const data = await sendVaultRequest<AutofillSessionView>({
            type: 'SAUTH_GET_AUTOFILL_SESSION',
            requestId,
            profileId,
          });
          setWalletLocked(false);
          setAutofillSession(data);
          setAutofillSelected({
            full_name: data.detectedFields.includes('full_name') && Boolean(data.availableFields.full_name),
            username: data.detectedFields.includes('username') && Boolean(data.availableFields.username),
            email: data.detectedFields.includes('email') && Boolean(data.availableFields.email),
            password: data.detectedFields.includes('password'),
          });
          setGenerateNewPassword(data.availableFields.passwordSource === 'generate');
          return;
        }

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
        const msg = err instanceof Error ? err.message : 'Unable to load request';
        if (msg === 'WALLET_LOCKED') {
          setWalletLocked(true);
        } else {
          setError(msg);
        }
      }
    },
    [mode, requestId],
  );

  useEffect(() => {
    void loadSession();
  }, [loadSession]);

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
      await loadSession();
    } catch {
      setError('Incorrect vault password.');
    } finally {
      setBusy(false);
    }
  }

  async function handleConsentDecision(decision: 'approved' | 'rejected') {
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

  async function handleAutofillDecision(decision: 'approved' | 'rejected') {
    if (!autofillSession) return;
    setBusy(true);
    setError(null);
    try {
      const selectedFields =
        decision === 'approved'
          ? autofillSession.detectedFields.filter((f) => autofillSelected[f])
          : [];
      await sendVaultRequest({
        type: 'SAUTH_SUBMIT_AUTOFILL',
        requestId: autofillSession.requestId,
        profileId: autofillSession.selectedProfileId,
        selectedFields,
        generateNewPassword,
        decision,
      });
      window.close();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to submit autofill');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="sauth-shell">
      <header className="sauth-header">
        <div className="sauth-brand">
          <div className="sauth-logo-dot">S</div>
          <span>{mode === 'autofill' ? 'SAuth Form Autofill' : 'SAuth Consent'}</span>
        </div>
        <span className="badge">{mode === 'autofill' ? 'Legacy Form' : 'Isolated'}</span>
      </header>

      {error && <div className="error-box">{error}</div>}

      {walletLocked && (
        <form className="card" onSubmit={handleUnlockAndLoad}>
          <h2>Unlock SAuth</h2>
          <p className="muted">
            {mode === 'autofill'
              ? 'Unlock your vault to approve form autofill on this website.'
              : 'Unlock your vault to review this website authentication request.'}
          </p>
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

      {!walletLocked && mode === 'autofill' && autofillSession && (
        <>
          <div className="card">
            <div className="muted">Target website</div>
            <div style={{ fontSize: 15, fontWeight: 700, wordBreak: 'break-all' }}>
              {autofillSession.canonicalOrigin}
            </div>
            <p className="muted">
              User-approved autofill for a non-SAuth login/signup form. This is not cryptographic
              SAP-1 authentication.
            </p>
          </div>

          <div className="card">
            <label className="label" htmlFor="autofill-profile">
              Identity profile
            </label>
            <select
              id="autofill-profile"
              className="select"
              value={autofillSession.selectedProfileId}
              onChange={(e) => void loadSession(e.target.value)}
            >
              {autofillSession.profiles.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.kind})
                </option>
              ))}
            </select>
          </div>

          <div className="card">
            <h2>Detected Form Fields</h2>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              {autofillSession.detectedFields.map((field) => {
                const valueText =
                  field === 'password'
                    ? generateNewPassword
                      ? 'Will generate & save a unique 20-char site password'
                      : autofillSession.availableFields.passwordSource === 'site'
                        ? 'Saved encrypted site password'
                        : autofillSession.availableFields.passwordSource === 'profile'
                          ? 'Saved profile legacy password'
                          : 'Will generate & save a unique 20-char site password'
                    : (autofillSession.availableFields[field] ?? 'Not set in this profile');

                const available =
                  field === 'password' || Boolean(autofillSession.availableFields[field]);

                return (
                  <label
                    key={field}
                    className="profile-item"
                    style={{
                      cursor: available ? 'pointer' : 'not-allowed',
                      opacity: available ? 1 : 0.55,
                    }}
                  >
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 600 }}>{AUTOFILL_LABELS[field]}</div>
                      <div className="muted mono" style={{ wordBreak: 'break-all' }}>
                        {valueText}
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      disabled={!available}
                      checked={Boolean(available && autofillSelected[field])}
                      onChange={(e) =>
                        setAutofillSelected((prev) => ({ ...prev, [field]: e.target.checked }))
                      }
                    />
                  </label>
                );
              })}
            </div>

            {autofillSession.detectedFields.includes('password') &&
              autofillSession.availableFields.passwordSource !== 'generate' && (
                <label className="row" style={{ cursor: 'pointer', fontSize: 12, marginTop: 4 }}>
                  <input
                    type="checkbox"
                    checked={generateNewPassword}
                    onChange={(e) => setGenerateNewPassword(e.target.checked)}
                  />
                  <span>Generate &amp; save a new unique password for this site</span>
                </label>
              )}
          </div>

          <div className="row">
            <button
              type="button"
              className="btn btn-secondary"
              style={{ flex: 1 }}
              disabled={busy}
              onClick={() => void handleAutofillDecision('rejected')}
            >
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-primary"
              style={{ flex: 1 }}
              disabled={busy}
              onClick={() => void handleAutofillDecision('approved')}
            >
              Approve &amp; Fill
            </button>
          </div>
        </>
      )}

      {result && (
        <div className="card">
          <h2>{result.decision === 'approved' ? 'Disclosure Approved' : 'Request Rejected'}</h2>
          <p className="muted">Origin: {result.canonicalOrigin}</p>
          {result.decision === 'approved' ? (
            <div className="mono" style={{ wordBreak: 'break-all' }}>
              Disclosed keys: {Object.keys(result.disclosedClaims).join(', ') || 'none'}
            </div>
          ) : (
            <p className="muted">No claims or keys were shared with this website.</p>
          )}
          <button type="button" className="btn btn-primary" onClick={() => window.close()}>
            Close Window
          </button>
        </div>
      )}

      {!walletLocked && mode === 'consent' && !result && session && (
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
              onChange={(e) => void loadSession(e.target.value)}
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
                  <div className="row" style={{ minWidth: 0 }}>
                    {row.key === 'profile_picture' && row.value && (
                      <img
                        src={row.value}
                        alt="Profile avatar"
                        style={{
                          width: 28,
                          height: 28,
                          borderRadius: '999px',
                          objectFit: 'cover',
                          flexShrink: 0,
                        }}
                      />
                    )}
                    <div style={{ minWidth: 0 }}>
                      <div style={{ fontWeight: 600 }}>{row.label}</div>
                      <div className="muted mono" style={{ wordBreak: 'break-all' }}>
                        {!row.available
                          ? 'Not set in this profile'
                          : row.key === 'profile_picture' && row.value?.startsWith('data:image/')
                            ? 'Uploaded image ready'
                            : row.value}
                      </div>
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
              onClick={() => void handleConsentDecision('rejected')}
            >
              Reject
            </button>
            <button
              type="button"
              className="btn btn-primary"
              style={{ flex: 1 }}
              disabled={busy}
              onClick={() => void handleConsentDecision('approved')}
            >
              Approve
            </button>
          </div>
        </>
      )}
    </div>
  );
}
