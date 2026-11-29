import type { ProfileKind, WalletPublicSummary } from '@sauth/storage';
import { useEffect, useState } from 'react';
import { sendVaultRequest, type PreviewOriginKeyData } from '../../../lib/messages';
import { ClaimsTab } from './ClaimsTab';
import { PermissionsTab } from './PermissionsTab';
import { SolanaTab } from './SolanaTab';

interface DashboardViewProps {
  summary: WalletPublicSummary;
  onUpdate: (summary: WalletPublicSummary) => void;
}

type DashboardTab = 'identities' | 'claims' | 'permissions' | 'solana';

function truncateDid(did: string): string {
  if (did.length <= 24) return did;
  return `${did.slice(0, 17)}...${did.slice(-6)}`;
}

export function DashboardView({ summary, onUpdate }: DashboardViewProps) {
  const [tab, setTab] = useState<DashboardTab>('identities');
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [newName, setNewName] = useState('');
  const [newKind, setNewKind] = useState<ProfileKind>('custom');

  const [previewOrigin, setPreviewOrigin] = useState('https://example.com');
  const [originIdentity, setOriginIdentity] = useState<PreviewOriginKeyData | null>(null);
  const [originError, setOriginError] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const activeProfile =
    summary.profiles.find((p) => p.id === summary.activeProfileId) ?? summary.profiles[0];

  useEffect(() => {
    let active = true;
    async function loadCurrentTabOrigin() {
      try {
        const tabs = await browser.tabs.query({ active: true, currentWindow: true });
        const rawUrl = tabs[0]?.url;
        if (rawUrl && (rawUrl.startsWith('https://') || rawUrl.startsWith('http://localhost'))) {
          const parsed = new URL(rawUrl);
          if (active) {
            setPreviewOrigin(parsed.origin);
          }
        }
      } catch {
        // tabs permission is optional; ignore when unavailable
      }
    }
    void loadCurrentTabOrigin();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    let active = true;
    async function derivePreview() {
      setOriginError(null);
      try {
        const data = await sendVaultRequest<PreviewOriginKeyData>({
          type: 'SAUTH_PREVIEW_ORIGIN_KEY',
          origin: previewOrigin,
          profileId: summary.activeProfileId ?? undefined,
        });
        if (active) setOriginIdentity(data);
      } catch (err) {
        if (active) {
          setOriginIdentity(null);
          setOriginError(err instanceof Error ? err.message : 'Invalid origin');
        }
      }
    }
    void derivePreview();
    return () => {
      active = false;
    };
  }, [previewOrigin, summary.activeProfileId]);

  async function handleSwitch(profileId: string) {
    setError(null);
    try {
      const next = await sendVaultRequest({ type: 'SAUTH_SWITCH_PROFILE', profileId });
      onUpdate(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to switch identity');
    }
  }

  async function handleCreateProfile(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!newName.trim()) {
      setError('Identity name is required');
      return;
    }
    try {
      const next = await sendVaultRequest({
        type: 'SAUTH_CREATE_PROFILE',
        name: newName.trim(),
        kind: newKind,
      });
      setNewName('');
      setShowCreateForm(false);
      onUpdate(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create identity');
    }
  }

  async function handleAutoLockChange(minutes: number) {
    setError(null);
    try {
      const next = await sendVaultRequest({ type: 'SAUTH_SET_AUTOLOCK', minutes });
      onUpdate(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update auto-lock');
    }
  }

  return (
    <>
      <nav className="tab-bar" aria-label="Wallet sections">
        <button
          type="button"
          className={`tab-btn ${tab === 'identities' ? 'active' : ''}`}
          onClick={() => setTab('identities')}
        >
          Identities
        </button>
        <button
          type="button"
          className={`tab-btn ${tab === 'claims' ? 'active' : ''}`}
          onClick={() => setTab('claims')}
        >
          Profile
        </button>
        <button
          type="button"
          className={`tab-btn ${tab === 'permissions' ? 'active' : ''}`}
          onClick={() => setTab('permissions')}
        >
          Sites ({summary.sitePermissions.length})
        </button>
        <button
          type="button"
          className={`tab-btn ${tab === 'solana' ? 'active' : ''}`}
          onClick={() => setTab('solana')}
        >
          Solana
        </button>
      </nav>

      {tab === 'claims' && activeProfile && (
        <ClaimsTab
          profile={activeProfile}
          profiles={summary.profiles}
          onSwitchProfile={handleSwitch}
          onUpdate={onUpdate}
        />
      )}

      {tab === 'permissions' && <PermissionsTab summary={summary} onUpdate={onUpdate} />}

      {tab === 'solana' && <SolanaTab />}

      {tab === 'identities' && (
        <>
          <div className="card">
            <div className="space-between">
              <div>
                <h2>Identities</h2>
                <p className="muted">Select active identity profile</p>
              </div>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => setShowCreateForm((v) => !v)}
              >
                {showCreateForm ? 'Cancel' : '+ New'}
              </button>
            </div>

            {showCreateForm && (
              <form onSubmit={handleCreateProfile} className="row" style={{ marginTop: 4 }}>
                <input
                  className="input"
                  placeholder="Identity name (e.g. Gaming)"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                />
                <select
                  className="select"
                  style={{ width: 120 }}
                  value={newKind}
                  onChange={(e) => setNewKind(e.target.value as ProfileKind)}
                >
                  <option value="custom">Custom</option>
                  <option value="personal">Personal</option>
                  <option value="professional">Professional</option>
                  <option value="anonymous">Anonymous</option>
                </select>
                <button type="submit" className="btn btn-primary btn-sm">
                  Add
                </button>
              </form>
            )}

            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {summary.profiles.map((profile) => {
                const isActive = profile.id === summary.activeProfileId;
                return (
                  <button
                    key={profile.id}
                    type="button"
                    className={`profile-item ${isActive ? 'active' : ''}`}
                    onClick={() => handleSwitch(profile.id)}
                  >
                    <div className="row" style={{ minWidth: 0 }}>
                      {profile.claims.profile_picture && (
                        <img
                          src={profile.claims.profile_picture}
                          alt={profile.name}
                          style={{
                            width: 30,
                            height: 30,
                            borderRadius: '999px',
                            objectFit: 'cover',
                            flexShrink: 0,
                          }}
                        />
                      )}
                      <div style={{ minWidth: 0 }}>
                        <div className="row">
                          <strong>{profile.name}</strong>
                          <span className="badge">{profile.kind}</span>
                        </div>
                        <div className="muted mono" style={{ marginTop: 2 }}>
                          {truncateDid(profile.did)}
                        </div>
                      </div>
                    </div>
                    {isActive && <span className="badge badge-active">Active</span>}
                  </button>
                );
              })}
            </div>

            {error && <div className="error-box">{error}</div>}
          </div>

          <div className="card">
            <h2>Per-Site Unlinkable Key</h2>
            <p className="muted">
              Each origin gets a unique SLIP-0010 Ed25519 public key for the active profile.
            </p>
            <input
              className="input mono"
              value={previewOrigin}
              onChange={(e) => setPreviewOrigin(e.target.value)}
              placeholder="https://example.com"
            />
            {originIdentity && (
              <div style={{ fontSize: 11.5 }}>
                <div className="muted">Derived site DID ({originIdentity.canonicalOrigin})</div>
                <div className="mono" style={{ wordBreak: 'break-all', marginTop: 2 }}>
                  {originIdentity.did}
                </div>
              </div>
            )}
            {originError && <div className="error-box">{originError}</div>}
          </div>

          <div className="card">
            <div className="space-between">
              <div>
                <div style={{ fontWeight: 600 }}>Auto-lock timeout</div>
                <div className="muted">Locks vault after inactivity</div>
              </div>
              <select
                className="select"
                style={{ width: 115 }}
                value={summary.autoLockMinutes}
                onChange={(e) => handleAutoLockChange(Number(e.target.value))}
              >
                <option value={5}>5 min</option>
                <option value={15}>15 min</option>
                <option value={30}>30 min</option>
                <option value={60}>60 min</option>
              </select>
            </div>
          </div>
        </>
      )}
    </>
  );
}
