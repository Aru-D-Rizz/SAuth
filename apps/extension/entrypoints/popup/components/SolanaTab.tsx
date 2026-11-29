import { base64UrlDecode, base64UrlEncode } from '@sauth/crypto';
import {
  DEFAULT_SAUTH_REGISTRY_PROGRAM_ID,
  type OnChainIdentityState,
  SAuthRegistryClient,
  SOLANA_DEVNET_RPC_URL,
  SolanaAddressSchema,
  buildConfigureRecoveryIx,
  buildInitializeIdentityIx,
  buildRevokeIdentityIx,
  buildUpdateControllerIx,
} from '@sauth/solana';
import { PublicKey, type TransactionInstruction } from '@solana/web3.js';
import { useCallback, useEffect, useState } from 'react';
import { sendVaultRequest } from '../../../lib/messages';

export function SolanaTab() {
  const [rootAddress, setRootAddress] = useState<string>('');
  const [programIdInput, setProgramIdInput] = useState(DEFAULT_SAUTH_REGISTRY_PROGRAM_ID);
  const [balanceSol, setBalanceSol] = useState<number | null>(null);
  const [programDeployed, setProgramDeployed] = useState<boolean | null>(null);
  const [registryState, setRegistryState] = useState<OnChainIdentityState | null>(null);

  const [guardiansInput, setGuardiansInput] = useState('');
  const [thresholdInput, setThresholdInput] = useState('2');
  const [newControllerInput, setNewControllerInput] = useState('');

  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refreshDevnetState = useCallback(async () => {
    setError(null);
    try {
      const addrRes = await sendVaultRequest<{ address: string }>({
        type: 'SAUTH_GET_ROOT_SOLANA_ADDRESS',
      });
      setRootAddress(addrRes.address);

      const validProgram = SolanaAddressSchema.safeParse(programIdInput.trim());
      if (!validProgram.success) {
        setProgramDeployed(false);
        return;
      }

      const client = new SAuthRegistryClient(SOLANA_DEVNET_RPC_URL, programIdInput.trim());
      const [bal, deployed, state] = await Promise.all([
        client.getBalanceSol(addrRes.address),
        client.isProgramDeployed(),
        client.fetchIdentityState(addrRes.address),
      ]);
      setBalanceSol(bal);
      setProgramDeployed(deployed);
      setRegistryState(state);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach Solana Devnet RPC');
    }
  }, [programIdInput]);

  useEffect(() => {
    void refreshDevnetState();
  }, [refreshDevnetState]);

  async function submitRootSignedTx(instructions: TransactionInstruction[], label: string) {
    if (!rootAddress) return;
    setBusy(true);
    setError(null);
    setStatusMsg(`Preparing ${label}...`);
    try {
      const client = new SAuthRegistryClient(SOLANA_DEVNET_RPC_URL, programIdInput.trim());
      const { transaction, messageBytes } = await client.prepareTransaction(
        rootAddress,
        instructions,
      );
      const signed = await sendVaultRequest<{
        signatureBase64Url: string;
        publicKeyBase58: string;
      }>({
        type: 'SAUTH_SIGN_SOLANA_MESSAGE',
        messageBase64Url: base64UrlEncode(messageBytes),
      });

      const txSig = await client.submitSignedTransaction(
        transaction,
        signed.publicKeyBase58,
        base64UrlDecode(signed.signatureBase64Url),
      );
      setStatusMsg(`${label} confirmed: ${txSig.slice(0, 14)}...`);
      await refreshDevnetState();
    } catch (err) {
      setStatusMsg(null);
      setError(err instanceof Error ? err.message : `${label} failed`);
    } finally {
      setBusy(false);
    }
  }

  async function handleAirdrop() {
    if (!rootAddress) return;
    setBusy(true);
    setError(null);
    setStatusMsg('Requesting 1 Devnet SOL...');
    try {
      const client = new SAuthRegistryClient(SOLANA_DEVNET_RPC_URL, programIdInput.trim());
      const sig = await client.requestDevnetAirdrop(rootAddress, 1);
      setStatusMsg(`Airdrop confirmed: ${sig.slice(0, 14)}...`);
      await refreshDevnetState();
    } catch (err) {
      setStatusMsg(null);
      setError(err instanceof Error ? err.message : 'Devnet airdrop rate-limited or failed');
    } finally {
      setBusy(false);
    }
  }

  async function handleRegister() {
    if (!rootAddress) return;
    const rootPk = new PublicKey(rootAddress);
    const progPk = new PublicKey(programIdInput.trim());
    await submitRootSignedTx([buildInitializeIdentityIx(rootPk, rootPk, progPk)], 'Register Identity');
  }

  async function handleConfigureRecovery(e: React.FormEvent) {
    e.preventDefault();
    if (!rootAddress) return;
    const guardians = guardiansInput
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (guardians.length === 0) {
      setError('Enter at least 1 guardian Base58 public key.');
      return;
    }
    for (const g of guardians) {
      if (!SolanaAddressSchema.safeParse(g).success) {
        setError(`Invalid guardian address: ${g}`);
        return;
      }
    }
    const threshold = Number(thresholdInput);
    if (!Number.isInteger(threshold) || threshold < 1 || threshold > guardians.length) {
      setError('Threshold must be between 1 and guardian count.');
      return;
    }

    const rootPk = new PublicKey(rootAddress);
    const progPk = new PublicKey(programIdInput.trim());
    await submitRootSignedTx(
      [
        buildConfigureRecoveryIx(
          rootPk,
          rootPk,
          rootPk,
          guardians.map((g) => new PublicKey(g)),
          threshold,
          0,
          progPk,
        ),
      ],
      'Configure Social Recovery',
    );
  }

  async function handleRotateController(e: React.FormEvent) {
    e.preventDefault();
    if (!rootAddress) return;
    const nextCtrl = newControllerInput.trim();
    if (!SolanaAddressSchema.safeParse(nextCtrl).success) {
      setError('Enter a valid Base58 controller public key.');
      return;
    }
    const rootPk = new PublicKey(rootAddress);
    const progPk = new PublicKey(programIdInput.trim());
    await submitRootSignedTx(
      [buildUpdateControllerIx(rootPk, rootPk, new PublicKey(nextCtrl), progPk)],
      'Rotate Controller',
    );
    setNewControllerInput('');
  }

  async function handleRevoke() {
    if (!rootAddress) return;
    const rootPk = new PublicKey(rootAddress);
    const progPk = new PublicKey(programIdInput.trim());
    await submitRootSignedTx(
      [buildRevokeIdentityIx(rootPk, rootPk, rootPk, 1, progPk)],
      'Revoke Identity',
    );
  }

  return (
    <>
      <div className="card">
        <div className="space-between">
          <h2>Solana Devnet Root</h2>
          <span className="badge">Devnet</span>
        </div>
        <p className="muted">
          Optional on-chain ownership &amp; recovery registry. Emails, names, avatars, and site
          logins never touch Solana.
        </p>

        <div className="muted mono" style={{ wordBreak: 'break-all' }}>
          {rootAddress || 'Loading root public key...'}
        </div>

        <div className="space-between">
          <div style={{ fontSize: 12 }}>
            Balance: <strong>{balanceSol !== null ? `${balanceSol.toFixed(4)} SOL` : '—'}</strong>
          </div>
          <div className="row">
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={!rootAddress}
              onClick={() => {
                void navigator.clipboard.writeText(rootAddress);
                setCopied(true);
                setTimeout(() => setCopied(false), 1500);
              }}
            >
              {copied ? 'Copied' : 'Copy'}
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              disabled={busy || !rootAddress}
              onClick={() => void handleAirdrop()}
            >
              Airdrop 1 SOL
            </button>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="space-between">
          <h2>sauth_registry</h2>
          <span className={`badge ${programDeployed ? 'badge-active' : ''}`}>
            {programDeployed === null
              ? 'Checking...'
              : programDeployed
                ? 'Deployed'
                : 'Not Deployed'}
          </span>
        </div>

        <div>
          <label className="label" htmlFor="program-id">
            Program ID (Devnet)
          </label>
          <div className="row">
            <input
              id="program-id"
              className="input mono"
              value={programIdInput}
              onChange={(e) => setProgramIdInput(e.target.value)}
            />
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => void refreshDevnetState()}
            >
              Refresh
            </button>
          </div>
        </div>

        {programDeployed === false && (
          <p className="muted">
            Program not found at this address on Devnet yet. Run{' '}
            <code className="mono">anchor deploy --provider.cluster devnet</code> in{' '}
            <code className="mono">programs/sauth-registry</code> and paste your Program ID above.
          </p>
        )}

        {registryState && (
          <div style={{ fontSize: 12 }}>
            <div className="muted mono" style={{ wordBreak: 'break-all' }}>
              Identity PDA: {registryState.identityPda}
            </div>
            {registryState.identity ? (
              <div style={{ marginTop: 6, display: 'flex', flexDirection: 'column', gap: 3 }}>
                <div>
                  Status: <strong>{registryState.identity.status.toUpperCase()}</strong> · Key v
                  {registryState.identity.keyVersion}
                </div>
                <div className="muted mono" style={{ wordBreak: 'break-all' }}>
                  Controller: {registryState.identity.controller}
                </div>
                {registryState.recoveryConfig && (
                  <div className="muted">
                    Guardians: {registryState.recoveryConfig.guardians.length} · Threshold:{' '}
                    {registryState.recoveryConfig.threshold}
                  </div>
                )}
              </div>
            ) : (
              <div style={{ marginTop: 8 }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  style={{ width: '100%' }}
                  disabled={busy || !programDeployed}
                  onClick={() => void handleRegister()}
                >
                  Register Identity on Devnet
                </button>
              </div>
            )}
          </div>
        )}

        {statusMsg && (
          <div
            style={{
              background: 'rgba(16, 185, 129, 0.14)',
              border: '1px solid rgba(16, 185, 129, 0.35)',
              color: '#6ee7b7',
              borderRadius: 8,
              padding: '7px 10px',
              fontSize: 12,
              wordBreak: 'break-all',
            }}
          >
            {statusMsg}
          </div>
        )}
        {error && <div className="error-box">{error}</div>}
      </div>

      {registryState?.identity && registryState.identity.status === 'active' && (
        <>
          <form className="card" onSubmit={handleConfigureRecovery}>
            <h2>Configure Social Recovery</h2>
            <div>
              <label className="label" htmlFor="guardians-input">
                Guardian pubkeys (comma or newline separated, 1–5)
              </label>
              <textarea
                id="guardians-input"
                className="textarea"
                placeholder="Pubkey1, Pubkey2, Pubkey3"
                value={guardiansInput}
                onChange={(e) => setGuardiansInput(e.target.value)}
              />
            </div>
            <div className="row">
              <div style={{ flex: 1 }}>
                <label className="label" htmlFor="threshold-input">
                  Threshold
                </label>
                <input
                  id="threshold-input"
                  type="number"
                  min={1}
                  max={5}
                  className="input"
                  value={thresholdInput}
                  onChange={(e) => setThresholdInput(e.target.value)}
                />
              </div>
              <button
                type="submit"
                className="btn btn-primary btn-sm"
                style={{ alignSelf: 'flex-end' }}
                disabled={busy}
              >
                Save Guardians
              </button>
            </div>
          </form>

          <form className="card" onSubmit={handleRotateController}>
            <h2>Controller &amp; Revocation</h2>
            <div className="row">
              <input
                className="input mono"
                placeholder="New controller Base58 pubkey"
                value={newControllerInput}
                onChange={(e) => setNewControllerInput(e.target.value)}
              />
              <button type="submit" className="btn btn-secondary btn-sm" disabled={busy}>
                Rotate
              </button>
            </div>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              style={{ borderColor: 'rgba(244,63,94,0.4)', color: '#fda4af' }}
              disabled={busy}
              onClick={() => void handleRevoke()}
            >
              Revoke Identity On-Chain
            </button>
          </form>
        </>
      )}
    </>
  );
}
