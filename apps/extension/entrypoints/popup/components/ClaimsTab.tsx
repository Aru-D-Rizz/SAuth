import { CLAIM_CATALOG, flattenProfileClaims } from '@sauth/identity';
import type { PublicProfileSummary, WalletPublicSummary } from '@sauth/storage';
import { useState } from 'react';
import { sendVaultRequest } from '../../../lib/messages';

interface ClaimsTabProps {
  profile: PublicProfileSummary;
  onUpdate: (summary: WalletPublicSummary) => void;
}

export function ClaimsTab({ profile, onUpdate }: ClaimsTabProps) {
  const [selectedKey, setSelectedKey] = useState<string>('username');
  const [customKey, setCustomKey] = useState('');
  const [value, setValue] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const flatClaims = flattenProfileClaims(profile.claims);
  const existingEntries = Object.entries(flatClaims);

  async function handleSaveClaim(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const key = selectedKey === '__custom__' ? customKey.trim().toLowerCase() : selectedKey;
    if (!key || !value.trim()) {
      setError('Both claim key and value are required.');
      return;
    }

    setBusy(true);
    try {
      const next = await sendVaultRequest({
        type: 'SAUTH_SET_CLAIM',
        profileId: profile.id,
        key,
        value: value.trim(),
      });
      setValue('');
      if (selectedKey === '__custom__') setCustomKey('');
      onUpdate(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save claim');
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(key: string) {
    setError(null);
    try {
      const next = await sendVaultRequest({
        type: 'SAUTH_DELETE_CLAIM',
        profileId: profile.id,
        key,
      });
      onUpdate(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete claim');
    }
  }

  return (
    <>
      <form className="card" onSubmit={handleSaveClaim}>
        <h2>Add / Edit Claim ({profile.name})</h2>
        <p className="muted">
          Claims stay encrypted locally and are only disclosed when you approve them.
        </p>

        <div>
          <label className="label" htmlFor="claim-key">
            Claim attribute
          </label>
          <select
            id="claim-key"
            className="select"
            value={selectedKey}
            onChange={(e) => setSelectedKey(e.target.value)}
          >
            {CLAIM_CATALOG.map((item) => (
              <option key={item.key} value={item.key}>
                {item.label} ({item.key})
              </option>
            ))}
            <option value="__custom__">Custom attribute...</option>
          </select>
        </div>

        {selectedKey === '__custom__' && (
          <div>
            <label className="label" htmlFor="custom-claim-key">
              Custom key (lowercase + underscores)
            </label>
            <input
              id="custom-claim-key"
              className="input mono"
              placeholder="e.g. github_handle"
              value={customKey}
              onChange={(e) => setCustomKey(e.target.value)}
            />
          </div>
        )}

        <div>
          <label className="label" htmlFor="claim-value">
            Value
          </label>
          <input
            id="claim-value"
            className="input"
            placeholder={
              CLAIM_CATALOG.find((c) => c.key === selectedKey)?.placeholder ?? 'Enter value'
            }
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
        </div>

        {error && <div className="error-box">{error}</div>}

        <button type="submit" className="btn btn-primary" disabled={busy}>
          {busy ? 'Saving...' : 'Save Claim'}
        </button>
      </form>

      <div className="card">
        <h2>Stored Claims</h2>
        {existingEntries.length === 0 ? (
          <p className="muted">No claims saved in {profile.name} yet.</p>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {existingEntries.map(([key, val]) => (
              <div key={key} className="profile-item" style={{ cursor: 'default' }}>
                <div style={{ minWidth: 0 }}>
                  <div className="mono" style={{ color: '#c7d2fe' }}>
                    {key}
                  </div>
                  <div style={{ wordBreak: 'break-all' }}>{val}</div>
                </div>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => void handleDelete(key)}
                >
                  Delete
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </>
  );
}
