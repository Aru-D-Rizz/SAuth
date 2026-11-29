import { Keypair, PublicKey } from '@solana/web3.js';
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_SAUTH_REGISTRY_PROGRAM_ID,
  anchorAccountDiscriminator,
  anchorInstructionDiscriminator,
  buildApproveRecoveryIx,
  buildConfigureRecoveryIx,
  buildExecuteRecoveryIx,
  buildInitializeIdentityIx,
  buildProposeRecoveryIx,
  buildRevokeIdentityIx,
  buildUpdateControllerIx,
  decodeIdentityRegistryAccount,
  decodeRecoveryConfigAccount,
  deriveIdentityPda,
  deriveRecoveryConfigPda,
  deriveRecoveryProposalPda,
  deriveRevocationRecordPda,
} from '../src';

describe('@sauth/solana registry client', () => {
  it('derives deterministic PDAs matching Anchor seeds', () => {
    const root = Keypair.generate().publicKey;
    const programId = new PublicKey(DEFAULT_SAUTH_REGISTRY_PROGRAM_ID);

    const [id1, bump1] = deriveIdentityPda(root, programId);
    const [id2, bump2] = deriveIdentityPda(root, programId);
    expect(id1.toBase58()).toBe(id2.toBase58());
    expect(bump1).toBe(bump2);

    const [rec] = deriveRecoveryConfigPda(id1, programId);
    const [prop1] = deriveRecoveryProposalPda(id1, 1n, programId);
    const [prop2] = deriveRecoveryProposalPda(id1, 2n, programId);
    const [rev] = deriveRevocationRecordPda(id1, programId);

    expect(new Set([id1.toBase58(), rec.toBase58(), prop1.toBase58(), prop2.toBase58(), rev.toBase58()]).size).toBe(5);
  });

  it('builds Anchor instruction payloads with 8-byte discriminators', () => {
    const root = Keypair.generate().publicKey;
    const g1 = Keypair.generate().publicKey;
    const g2 = Keypair.generate().publicKey;
    const newCtrl = Keypair.generate().publicKey;

    const initIx = buildInitializeIdentityIx(root, root);
    expect(initIx.data.subarray(0, 8)).toEqual(
      Buffer.from(anchorInstructionDiscriminator('initialize_identity')),
    );

    const updIx = buildUpdateControllerIx(root, root, newCtrl);
    expect(updIx.data.length).toBe(8 + 32);

    const cfgIx = buildConfigureRecoveryIx(root, root, root, [g1, g2], 2, 60);
    expect(cfgIx.data.length).toBe(8 + 4 + 64 + 1 + 8);

    const propIx = buildProposeRecoveryIx(g1, g1, root, newCtrl, 1n);
    expect(propIx.data.length).toBe(8 + 32);

    const appIx = buildApproveRecoveryIx(g2, root, 1n);
    expect(appIx.data.length).toBe(8);

    const execIx = buildExecuteRecoveryIx(root, 1n);
    expect(execIx.data.length).toBe(8);

    const revIx = buildRevokeIdentityIx(root, root, root, 2);
    expect(revIx.data.length).toBe(9);
  });

  it('decodes Borsh-encoded IdentityRegistry and RecoveryConfig accounts', () => {
    const root = Keypair.generate().publicKey;
    const ctrl = Keypair.generate().publicKey;
    const recPda = Keypair.generate().publicKey;
    const g1 = Keypair.generate().publicKey;
    const g2 = Keypair.generate().publicKey;

    const idBuf = new Uint8Array(126);
    idBuf.set(anchorAccountDiscriminator('IdentityRegistry'), 0);
    idBuf.set(root.toBytes(), 8);
    idBuf.set(ctrl.toBytes(), 40);
    idBuf.set(recPda.toBytes(), 72);
    const idView = new DataView(idBuf.buffer);
    idView.setUint32(104, 3, true);
    idBuf[108] = 0;
    idView.setBigInt64(109, 1795930000n, true);
    idView.setBigInt64(117, 1795930100n, true);
    idBuf[125] = 254;

    const decodedId = decodeIdentityRegistryAccount(root.toBase58(), idBuf);
    expect(decodedId.rootOwner).toBe(root.toBase58());
    expect(decodedId.controller).toBe(ctrl.toBase58());
    expect(decodedId.keyVersion).toBe(3);
    expect(decodedId.status).toBe('active');
    expect(decodedId.bump).toBe(254);

    const recBuf = new Uint8Array(44 + 64 + 18);
    recBuf.set(anchorAccountDiscriminator('RecoveryConfig'), 0);
    recBuf.set(root.toBytes(), 8);
    const recView = new DataView(recBuf.buffer);
    recView.setUint32(40, 2, true);
    recBuf.set(g1.toBytes(), 44);
    recBuf.set(g2.toBytes(), 76);
    recBuf[108] = 2;
    recView.setBigUint64(109, 4n, true);
    recView.setBigInt64(117, 300n, true);
    recBuf[125] = 251;

    const decodedRec = decodeRecoveryConfigAccount(recPda.toBase58(), recBuf);
    expect(decodedRec.guardians).toEqual([g1.toBase58(), g2.toBase58()]);
    expect(decodedRec.threshold).toBe(2);
    expect(decodedRec.recoveryNonce).toBe(4n);
    expect(decodedRec.recoveryDelaySecs).toBe(300);
  });
});
