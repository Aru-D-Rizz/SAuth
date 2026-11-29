import type { WalletPublicSummary } from '@sauth/storage';
import { useState } from 'react';
import { sendVaultRequest } from '../../../lib/messages';

interface PermissionsTabProps {
  summary: WalletPublicSummary;
  onUpdate: (summary: WalletPublicSummary) => void;
}

export function PermissionsTab({ summary, onUpdate }: PermissionsTabProps) {
  const [testOrigin, setTestOrigin] = useState('https://demo.sauth.local');
  const [error, setError] = useState<string | null>(null);

  async function handleRevoke(origin: string) {
    setError(null);
    try {
      const next = await sendVaultRequest({ type: 'SAUTH_REVOKE_SITE', origin });
      onUpdate(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke permission');
    }
  }

  async function handleOpenConsentPreview() {
    setError(null);
    try {
      await sendVaultRequest({
        type: 'SAUTH_OPEN_CONSENT_PREVIEW',
        origin: testOrigin,
        requestedClaims: ['username', 'email', 'full_name', 'phone'],
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to open consent window');
    }
  }

  return (
    <>
      <div className="card">
        <h2>Consent Window Preview</h2>
        <p className="muted">
          Launch the isolated consent window to test selective disclosure for an origin.
        </p>
        <div className="row">
          <input
            className="input mono"
            value={testOrigin}
            onChange={(e) => setTestOrigin(e.target.value)}
            placeholder="https://example.com"
          />
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => void handleOpenConsentPreview()}
          >
            Test
          </button>
        </div>
        {error && <div className="error-box">{error}</div>}
      </div>

      <div className="card">
        <h2>Connected Sites</h2>
        {summary.sitePermissions.length === 0 ? (
          <p className="muted">No persistent site permissions granted.</p>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {summary.sitePermissions.map((perm) => (
              <div key={perm.canonicalOrigin} className="profile-item" style={{ cursor: 'default' }}>
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontWeight: 600, wordBreak: 'break-all' }}>
                    {perm.canonicalOrigin}
                  </div>
                  <div className="muted">
                    Profile: {perm.profileId} · Claims:{' '}
                    {perm.approvedClaims.length > 0 ? perm.approvedClaims.join(', ') : 'none'}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => void handleRevoke(perm.canonicalOrigin)}
                >
                  Revoke
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="card">
        <h2>Permission History</h2>
        {summary.permissionHistory.length === 0 ? (
          <p className="muted">No consent decisions recorded yet.</p>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {summary.permissionHistory.slice(0, 15).map((entry) => (
              <div key={entry.id} className="profile-item" style={{ cursor: 'default' }}>
                <div style={{ minWidth: 0 }}>
                  <div className="row">
                    <span className="badge">{entry.decision}</span>
                    <strong style={{ wordBreak: 'break-all' }}>{entry.canonicalOrigin}</strong>
                  </div>
                  <div className="muted" style={{ marginTop: 2 }}>
                    {entry.profileId} ·{' '}
                    {entry.disclosedClaims.length > 0
                      ? entry.disclosedClaims.join(', ')
                      : 'no claims'}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </>
  );
}
