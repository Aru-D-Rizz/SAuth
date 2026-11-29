import { generateStrongPassword } from '@sauth/crypto';
import { flattenProfileClaims } from '@sauth/identity';
import type { PublicProfileSummary, WalletPublicSummary } from '@sauth/storage';
import { useEffect, useState } from 'react';
import { resizeProfileImageToDataUrl } from '../../../lib/imageUpload';
import { sendVaultRequest } from '../../../lib/messages';

interface ClaimsTabProps {
  profile: PublicProfileSummary;
  profiles: PublicProfileSummary[];
  onSwitchProfile: (profileId: string) => Promise<void>;
  onUpdate: (summary: WalletPublicSummary) => void;
}

export function ClaimsTab({ profile, profiles, onSwitchProfile, onUpdate }: ClaimsTabProps) {
  const [fullName, setFullName] = useState(profile.claims.full_name ?? '');
  const [username, setUsername] = useState(profile.claims.username ?? '');
  const [email, setEmail] = useState(profile.claims.email ?? '');
  const [profilePicture, setProfilePicture] = useState(profile.claims.profile_picture ?? '');
  const [phone, setPhone] = useState(profile.claims.phone ?? '');
  const [dateOfBirth, setDateOfBirth] = useState(profile.claims.date_of_birth ?? '');
  const [country, setCountry] = useState(profile.claims.country ?? '');
  const [showMoreFields, setShowMoreFields] = useState(false);

  const [customKey, setCustomKey] = useState('');
  const [customValue, setCustomValue] = useState('');

  const [localPassword, setLocalPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [copiedPassword, setCopiedPassword] = useState(false);

  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setFullName(profile.claims.full_name ?? '');
    setUsername(profile.claims.username ?? '');
    setEmail(profile.claims.email ?? '');
    setProfilePicture(profile.claims.profile_picture ?? '');
    setPhone(profile.claims.phone ?? '');
    setDateOfBirth(profile.claims.date_of_birth ?? '');
    setCountry(profile.claims.country ?? '');
    setSavedNotice(null);
    setError(null);
    setShowPassword(false);

    let active = true;
    void sendVaultRequest<{ password: string | null }>({
      type: 'SAUTH_GET_LOCAL_PASSWORD',
      profileId: profile.id,
    })
      .then((res) => {
        if (active) setLocalPassword(res.password ?? '');
      })
      .catch(() => {
        if (active) setLocalPassword('');
      });

    return () => {
      active = false;
    };
  }, [profile]);

  const customEntries = Object.entries(flattenProfileClaims({ custom: profile.claims.custom }));

  async function handleSaveProfile(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSavedNotice(null);
    setBusy(true);
    try {
      const next = await sendVaultRequest({
        type: 'SAUTH_UPDATE_PROFILE_CLAIMS',
        profileId: profile.id,
        updates: {
          full_name: fullName.trim() || null,
          username: username.trim() || null,
          email: email.trim() || null,
          profile_picture: profilePicture.trim() || null,
          phone: phone.trim() || null,
          date_of_birth: dateOfBirth.trim() || null,
          country: country.trim() || null,
        },
      });
      onUpdate(next);
      setSavedNotice(`Saved ${profile.name} profile.`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save profile');
    } finally {
      setBusy(false);
    }
  }

  async function handleAddCustom(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSavedNotice(null);
    if (!customKey.trim() || !customValue.trim()) {
      setError('Both custom key and value are required.');
      return;
    }
    try {
      const next = await sendVaultRequest({
        type: 'SAUTH_SET_CLAIM',
        profileId: profile.id,
        key: customKey.trim().toLowerCase(),
        value: customValue.trim(),
      });
      setCustomKey('');
      setCustomValue('');
      onUpdate(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add custom attribute');
    }
  }

  async function handleDeleteClaim(key: string) {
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

  function handleGeneratePassword() {
    const generated = generateStrongPassword(20);
    setLocalPassword(generated);
    setShowPassword(true);
    setSavedNotice(null);
  }

  async function handleCopyPassword() {
    if (!localPassword) return;
    await navigator.clipboard.writeText(localPassword);
    setCopiedPassword(true);
    setTimeout(() => setCopiedPassword(false), 1600);
  }

  async function handleSaveLocalPassword(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSavedNotice(null);
    try {
      const next = await sendVaultRequest({
        type: 'SAUTH_SET_LOCAL_PASSWORD',
        profileId: profile.id,
        password: localPassword.trim() ? localPassword : null,
      });
      onUpdate(next);
      setSavedNotice(
        localPassword.trim()
          ? `Saved local password for ${profile.name}.`
          : `Cleared local password for ${profile.name}.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save local password');
    }
  }

  return (
    <>
      <div className="card">
        <div className="space-between">
          <h2>Edit Profile</h2>
          <select
            aria-label="Select profile to edit"
            className="select"
            style={{ width: 155 }}
            value={profile.id}
            onChange={(e) => void onSwitchProfile(e.target.value)}
          >
            {profiles.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.kind})
              </option>
            ))}
          </select>
        </div>

        <form onSubmit={handleSaveProfile} style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
          <div>
            <label className="label" htmlFor="prof-fullname">
              Full Name
            </label>
            <input
              id="prof-fullname"
              className="input"
              placeholder="Aldrid Ferns"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
            />
          </div>

          <div>
            <label className="label" htmlFor="prof-username">
              Username
            </label>
            <input
              id="prof-username"
              className="input"
              placeholder="aldrid"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </div>

          <div>
            <label className="label" htmlFor="prof-email">
              Email
            </label>
            <input
              id="prof-email"
              type="email"
              className="input"
              placeholder="user@example.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>

          <div>
            <label className="label" htmlFor="prof-pic">
              Profile Picture
            </label>
            <div className="row" style={{ marginBottom: 6 }}>
              {profilePicture ? (
                <img
                  src={profilePicture}
                  alt={`${profile.name} avatar`}
                  style={{
                    width: 44,
                    height: 44,
                    borderRadius: '999px',
                    objectFit: 'cover',
                    border: '1px solid var(--border)',
                    flexShrink: 0,
                  }}
                />
              ) : (
                <div
                  style={{
                    width: 44,
                    height: 44,
                    borderRadius: '999px',
                    background: 'var(--surface-2)',
                    border: '1px solid var(--border)',
                    display: 'grid',
                    placeItems: 'center',
                    fontWeight: 700,
                    color: 'var(--muted)',
                    flexShrink: 0,
                  }}
                >
                  {profile.name.slice(0, 1).toUpperCase()}
                </div>
              )}

              <label className="btn btn-secondary btn-sm" style={{ cursor: 'pointer' }}>
                Upload Image
                <input
                  type="file"
                  accept="image/png,image/jpeg,image/webp"
                  style={{ display: 'none' }}
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    e.target.value = '';
                    if (!file) return;
                    setError(null);
                    void resizeProfileImageToDataUrl(file)
                      .then((dataUrl) => setProfilePicture(dataUrl))
                      .catch((err) =>
                        setError(err instanceof Error ? err.message : 'Failed to process image'),
                      );
                  }}
                />
              </label>

              {profilePicture && (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setProfilePicture('')}
                >
                  Remove
                </button>
              )}
            </div>
            <input
              id="prof-pic"
              className="input mono"
              placeholder="Or paste https:// image URL"
              value={profilePicture.startsWith('data:image/') ? '' : profilePicture}
              onChange={(e) => setProfilePicture(e.target.value)}
            />
          </div>

          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => setShowMoreFields((v) => !v)}
          >
            {showMoreFields ? 'Hide optional fields' : 'More optional fields (Phone, DOB, Country)'}
          </button>

          {showMoreFields && (
            <>
              <div>
                <label className="label" htmlFor="prof-phone">
                  Phone
                </label>
                <input
                  id="prof-phone"
                  className="input"
                  placeholder="+1 555 0100"
                  value={phone}
                  onChange={(e) => setPhone(e.target.value)}
                />
              </div>
              <div>
                <label className="label" htmlFor="prof-dob">
                  Date of Birth (YYYY-MM-DD)
                </label>
                <input
                  id="prof-dob"
                  className="input"
                  placeholder="1999-05-15"
                  value={dateOfBirth}
                  onChange={(e) => setDateOfBirth(e.target.value)}
                />
              </div>
              <div>
                <label className="label" htmlFor="prof-country">
                  Country
                </label>
                <input
                  id="prof-country"
                  className="input"
                  placeholder="IN"
                  value={country}
                  onChange={(e) => setCountry(e.target.value)}
                />
              </div>
            </>
          )}

          {error && <div className="error-box">{error}</div>}
          {savedNotice && (
            <div
              style={{
                background: 'rgba(16, 185, 129, 0.14)',
                border: '1px solid rgba(16, 185, 129, 0.35)',
                color: '#6ee7b7',
                borderRadius: 8,
                padding: '7px 10px',
                fontSize: 12,
              }}
            >
              {savedNotice}
            </div>
          )}

          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Saving...' : `Save ${profile.name} Details`}
          </button>
        </form>
      </div>

      <form className="card" onSubmit={handleSaveLocalPassword}>
        <div className="space-between">
          <h2>Legacy Password (Local Only)</h2>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={handleGeneratePassword}
          >
            Generate
          </button>
        </div>
        <p className="muted">
          SAuth logins use Ed25519 keys (passwordless). This encrypted password is only for
          non-SAuth legacy sites and is never shared in SAP-1 logins.
        </p>

        <div className="row">
          <input
            type={showPassword ? 'text' : 'password'}
            className="input mono"
            placeholder="Generate or enter a password"
            value={localPassword}
            onChange={(e) => setLocalPassword(e.target.value)}
          />
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => setShowPassword((v) => !v)}
          >
            {showPassword ? 'Hide' : 'Show'}
          </button>
        </div>

        <div className="row">
          <button type="submit" className="btn btn-primary btn-sm" style={{ flex: 1 }}>
            Save Password
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            disabled={!localPassword}
            onClick={() => void handleCopyPassword()}
          >
            {copiedPassword ? 'Copied' : 'Copy'}
          </button>
          {profile.hasLocalPassword && (
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => {
                setLocalPassword('');
                void sendVaultRequest({
                  type: 'SAUTH_SET_LOCAL_PASSWORD',
                  profileId: profile.id,
                  password: null,
                }).then(onUpdate);
              }}
            >
              Clear
            </button>
          )}
        </div>
      </form>

      <form className="card" onSubmit={handleAddCustom}>
        <h2>Custom Attributes</h2>
        <div className="row">
          <input
            className="input mono"
            placeholder="key (e.g. github)"
            value={customKey}
            onChange={(e) => setCustomKey(e.target.value)}
          />
          <input
            className="input"
            placeholder="value"
            value={customValue}
            onChange={(e) => setCustomValue(e.target.value)}
          />
          <button type="submit" className="btn btn-secondary btn-sm">
            Add
          </button>
        </div>

        {customEntries.length > 0 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {customEntries.map(([key, val]) => (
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
                  onClick={() => void handleDeleteClaim(key)}
                >
                  Delete
                </button>
              </div>
            ))}
          </div>
        )}
      </form>
    </>
  );
}
