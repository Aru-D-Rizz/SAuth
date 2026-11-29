import { sha256 } from '@noble/hashes/sha2.js';
import {
  Connection,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
} from '@solana/web3.js';
import bs58 from 'bs58';
import { z } from 'zod';

export const DEFAULT_SAUTH_REGISTRY_PROGRAM_ID =
  '3ggFLZtbhrtqMYPt1XnNhjV9dvokEqeLFhkUpJwxSEcm';
export const SOLANA_DEVNET_RPC_URL = 'https://api.devnet.solana.com';

const textEncoder = new TextEncoder();

export const IDENTITY_SEED = textEncoder.encode('identity');
export const RECOVERY_SEED = textEncoder.encode('recovery');
export const PROPOSAL_SEED = textEncoder.encode('proposal');
export const REVOCATION_SEED = textEncoder.encode('revocation');

export const SolanaAddressSchema = z.string().refine((val) => {
  try {
    const decoded = bs58.decode(val.trim());
    return decoded.length === 32;
  } catch {
    return false;
  }
}, 'Invalid Solana Base58 public key');

export interface IdentityRegistryAccount {
  address: string;
  rootOwner: string;
  controller: string;
  recoveryConfig: string;
  keyVersion: number;
  status: 'active' | 'revoked';
  createdAt: number;
  updatedAt: number;
  bump: number;
}

export interface RecoveryConfigAccount {
  address: string;
  identity: string;
  guardians: string[];
  threshold: number;
  recoveryNonce: bigint;
  recoveryDelaySecs: number;
  bump: number;
}

export interface RecoveryProposalAccount {
  address: string;
  identity: string;
  newController: string;
  proposer: string;
  approvals: string[];
  nonce: bigint;
  proposedAt: number;
  executableAfter: number;
  executed: boolean;
  cancelled: boolean;
  bump: number;
}

export interface OnChainIdentityState {
  programId: string;
  identityPda: string;
  identity: IdentityRegistryAccount | null;
  recoveryConfig: RecoveryConfigAccount | null;
}

export function anchorInstructionDiscriminator(instructionName: string): Uint8Array {
  return sha256(textEncoder.encode(`global:${instructionName}`)).slice(0, 8);
}

export function anchorAccountDiscriminator(accountName: string): Uint8Array {
  return sha256(textEncoder.encode(`account:${accountName}`)).slice(0, 8);
}

function u64ToLeBytes(value: bigint | number): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(value), true);
  return buf;
}

function i64ToLeBytes(value: bigint | number): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigInt64(0, BigInt(value), true);
  return buf;
}

function u32ToLeBytes(value: number): Uint8Array {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, value, true);
  return buf;
}

function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function toBuffer(bytes: Uint8Array): Buffer {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

export function deriveIdentityPda(
  rootOwner: PublicKey,
  programId = new PublicKey(DEFAULT_SAUTH_REGISTRY_PROGRAM_ID),
): [PublicKey, number] {
  return PublicKey.findProgramAddressSync([IDENTITY_SEED, rootOwner.toBytes()], programId);
}

export function deriveRecoveryConfigPda(
  identityPda: PublicKey,
  programId = new PublicKey(DEFAULT_SAUTH_REGISTRY_PROGRAM_ID),
): [PublicKey, number] {
  return PublicKey.findProgramAddressSync([RECOVERY_SEED, identityPda.toBytes()], programId);
}

export function deriveRecoveryProposalPda(
  identityPda: PublicKey,
  nonce: bigint | number,
  programId = new PublicKey(DEFAULT_SAUTH_REGISTRY_PROGRAM_ID),
): [PublicKey, number] {
  return PublicKey.findProgramAddressSync(
    [PROPOSAL_SEED, identityPda.toBytes(), u64ToLeBytes(nonce)],
    programId,
  );
}

export function deriveRevocationRecordPda(
  identityPda: PublicKey,
  programId = new PublicKey(DEFAULT_SAUTH_REGISTRY_PROGRAM_ID),
): [PublicKey, number] {
  return PublicKey.findProgramAddressSync([REVOCATION_SEED, identityPda.toBytes()], programId);
}

export function decodeIdentityRegistryAccount(
  address: string,
  data: Uint8Array,
): IdentityRegistryAccount {
  if (data.length < 126) {
    throw new Error('Invalid IdentityRegistry account length');
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const rootOwner = new PublicKey(data.slice(8, 40)).toBase58();
  const controller = new PublicKey(data.slice(40, 72)).toBase58();
  const recoveryConfig = new PublicKey(data.slice(72, 104)).toBase58();
  const keyVersion = view.getUint32(104, true);
  const statusByte = data[108]!;
  const createdAt = Number(view.getBigInt64(109, true));
  const updatedAt = Number(view.getBigInt64(117, true));
  const bump = data[125]!;

  return {
    address,
    rootOwner,
    controller,
    recoveryConfig,
    keyVersion,
    status: statusByte === 1 ? 'revoked' : 'active',
    createdAt,
    updatedAt,
    bump,
  };
}

export function decodeRecoveryConfigAccount(
  address: string,
  data: Uint8Array,
): RecoveryConfigAccount {
  if (data.length < 62) {
    throw new Error('Invalid RecoveryConfig account length');
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const identity = new PublicKey(data.slice(8, 40)).toBase58();
  const count = view.getUint32(40, true);
  let offset = 44;
  const guardians: string[] = [];
  for (let i = 0; i < count; i++) {
    guardians.push(new PublicKey(data.slice(offset, offset + 32)).toBase58());
    offset += 32;
  }
  const threshold = data[offset]!;
  offset += 1;
  const recoveryNonce = view.getBigUint64(offset, true);
  offset += 8;
  const recoveryDelaySecs = Number(view.getBigInt64(offset, true));
  offset += 8;
  const bump = data[offset]!;

  return {
    address,
    identity,
    guardians,
    threshold,
    recoveryNonce,
    recoveryDelaySecs,
    bump,
  };
}

export function decodeRecoveryProposalAccount(
  address: string,
  data: Uint8Array,
): RecoveryProposalAccount {
  if (data.length < 135) {
    throw new Error('Invalid RecoveryProposal account length');
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const identity = new PublicKey(data.slice(8, 40)).toBase58();
  const newController = new PublicKey(data.slice(40, 72)).toBase58();
  const proposer = new PublicKey(data.slice(72, 104)).toBase58();
  const count = view.getUint32(104, true);
  let offset = 108;
  const approvals: string[] = [];
  for (let i = 0; i < count; i++) {
    approvals.push(new PublicKey(data.slice(offset, offset + 32)).toBase58());
    offset += 32;
  }
  const nonce = view.getBigUint64(offset, true);
  offset += 8;
  const proposedAt = Number(view.getBigInt64(offset, true));
  offset += 8;
  const executableAfter = Number(view.getBigInt64(offset, true));
  offset += 8;
  const executed = data[offset]! === 1;
  const cancelled = data[offset + 1]! === 1;
  const bump = data[offset + 2]!;

  return {
    address,
    identity,
    newController,
    proposer,
    approvals,
    nonce,
    proposedAt,
    executableAfter,
    executed,
    cancelled,
    bump,
  };
}

export function buildInitializeIdentityIx(
  payer: PublicKey,
  rootOwner: PublicKey,
  programId = new PublicKey(DEFAULT_SAUTH_REGISTRY_PROGRAM_ID),
): TransactionInstruction {
  const [identityPda] = deriveIdentityPda(rootOwner, programId);
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: rootOwner, isSigner: true, isWritable: false },
      { pubkey: identityPda, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: toBuffer(anchorInstructionDiscriminator('initialize_identity')),
  });
}

export function buildUpdateControllerIx(
  controller: PublicKey,
  rootOwner: PublicKey,
  newController: PublicKey,
  programId = new PublicKey(DEFAULT_SAUTH_REGISTRY_PROGRAM_ID),
): TransactionInstruction {
  const [identityPda] = deriveIdentityPda(rootOwner, programId);
  const data = concatBytes(
    anchorInstructionDiscriminator('update_controller'),
    newController.toBytes(),
  );
  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: controller, isSigner: true, isWritable: false },
      { pubkey: identityPda, isSigner: false, isWritable: true },
    ],
    data: toBuffer(data),
  });
}

export function buildConfigureRecoveryIx(
  payer: PublicKey,
  controller: PublicKey,
  rootOwner: PublicKey,
  guardians: PublicKey[],
  threshold: number,
  recoveryDelaySecs = 0,
  programId = new PublicKey(DEFAULT_SAUTH_REGISTRY_PROGRAM_ID),
): TransactionInstruction {
  const [identityPda] = deriveIdentityPda(rootOwner, programId);
  const [recoveryConfigPda] = deriveRecoveryConfigPda(identityPda, programId);
  const guardianBytes = concatBytes(...guardians.map((g) => g.toBytes()));
  const data = concatBytes(
    anchorInstructionDiscriminator('configure_recovery'),
    u32ToLeBytes(guardians.length),
    guardianBytes,
    new Uint8Array([threshold]),
    i64ToLeBytes(recoveryDelaySecs),
  );

  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: controller, isSigner: true, isWritable: false },
      { pubkey: identityPda, isSigner: false, isWritable: true },
      { pubkey: recoveryConfigPda, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: toBuffer(data),
  });
}

export function buildProposeRecoveryIx(
  payer: PublicKey,
  proposer: PublicKey,
  rootOwner: PublicKey,
  newController: PublicKey,
  nextNonce: bigint | number,
  programId = new PublicKey(DEFAULT_SAUTH_REGISTRY_PROGRAM_ID),
): TransactionInstruction {
  const [identityPda] = deriveIdentityPda(rootOwner, programId);
  const [recoveryConfigPda] = deriveRecoveryConfigPda(identityPda, programId);
  const [proposalPda] = deriveRecoveryProposalPda(identityPda, nextNonce, programId);
  const data = concatBytes(
    anchorInstructionDiscriminator('propose_recovery'),
    newController.toBytes(),
  );

  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: proposer, isSigner: true, isWritable: false },
      { pubkey: identityPda, isSigner: false, isWritable: false },
      { pubkey: recoveryConfigPda, isSigner: false, isWritable: true },
      { pubkey: proposalPda, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: toBuffer(data),
  });
}

export function buildApproveRecoveryIx(
  guardian: PublicKey,
  rootOwner: PublicKey,
  proposalNonce: bigint | number,
  programId = new PublicKey(DEFAULT_SAUTH_REGISTRY_PROGRAM_ID),
): TransactionInstruction {
  const [identityPda] = deriveIdentityPda(rootOwner, programId);
  const [recoveryConfigPda] = deriveRecoveryConfigPda(identityPda, programId);
  const [proposalPda] = deriveRecoveryProposalPda(identityPda, proposalNonce, programId);

  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: guardian, isSigner: true, isWritable: false },
      { pubkey: identityPda, isSigner: false, isWritable: false },
      { pubkey: recoveryConfigPda, isSigner: false, isWritable: false },
      { pubkey: proposalPda, isSigner: false, isWritable: true },
    ],
    data: toBuffer(anchorInstructionDiscriminator('approve_recovery')),
  });
}

export function buildExecuteRecoveryIx(
  rootOwner: PublicKey,
  proposalNonce: bigint | number,
  programId = new PublicKey(DEFAULT_SAUTH_REGISTRY_PROGRAM_ID),
): TransactionInstruction {
  const [identityPda] = deriveIdentityPda(rootOwner, programId);
  const [recoveryConfigPda] = deriveRecoveryConfigPda(identityPda, programId);
  const [proposalPda] = deriveRecoveryProposalPda(identityPda, proposalNonce, programId);

  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: identityPda, isSigner: false, isWritable: true },
      { pubkey: recoveryConfigPda, isSigner: false, isWritable: false },
      { pubkey: proposalPda, isSigner: false, isWritable: true },
    ],
    data: toBuffer(anchorInstructionDiscriminator('execute_recovery')),
  });
}

export function buildRevokeIdentityIx(
  payer: PublicKey,
  controller: PublicKey,
  rootOwner: PublicKey,
  reasonCode = 1,
  programId = new PublicKey(DEFAULT_SAUTH_REGISTRY_PROGRAM_ID),
): TransactionInstruction {
  const [identityPda] = deriveIdentityPda(rootOwner, programId);
  const [revocationPda] = deriveRevocationRecordPda(identityPda, programId);
  const data = concatBytes(
    anchorInstructionDiscriminator('revoke_identity'),
    new Uint8Array([reasonCode & 0xff]),
  );

  return new TransactionInstruction({
    programId,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: controller, isSigner: true, isWritable: false },
      { pubkey: identityPda, isSigner: false, isWritable: true },
      { pubkey: revocationPda, isSigner: false, isWritable: true },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data: toBuffer(data),
  });
}

export class SAuthRegistryClient {
  private readonly connection: Connection;
  private readonly programId: PublicKey;

  constructor(
    rpcUrl = SOLANA_DEVNET_RPC_URL,
    programId = DEFAULT_SAUTH_REGISTRY_PROGRAM_ID,
  ) {
    this.connection = new Connection(rpcUrl, 'confirmed');
    this.programId = new PublicKey(programId);
  }

  async getBalanceSol(address: string): Promise<number> {
    const lamports = await this.connection.getBalance(new PublicKey(address));
    return lamports / 1_000_000_000;
  }

  async requestDevnetAirdrop(address: string, sol = 1): Promise<string> {
    const sig = await this.connection.requestAirdrop(
      new PublicKey(address),
      Math.round(sol * 1_000_000_000),
    );
    await this.connection.confirmTransaction(sig, 'confirmed');
    return sig;
  }

  async fetchIdentityState(rootOwnerAddress: string): Promise<OnChainIdentityState> {
    const rootOwner = new PublicKey(rootOwnerAddress);
    const [identityPda] = deriveIdentityPda(rootOwner, this.programId);
    const [recoveryPda] = deriveRecoveryConfigPda(identityPda, this.programId);

    const [idInfo, recInfo] = await this.connection.getMultipleAccountsInfo([
      identityPda,
      recoveryPda,
    ]);

    return {
      programId: this.programId.toBase58(),
      identityPda: identityPda.toBase58(),
      identity: idInfo ? decodeIdentityRegistryAccount(identityPda.toBase58(), idInfo.data) : null,
      recoveryConfig: recInfo
        ? decodeRecoveryConfigAccount(recoveryPda.toBase58(), recInfo.data)
        : null,
    };
  }

  async isProgramDeployed(): Promise<boolean> {
    const info = await this.connection.getAccountInfo(this.programId);
    return Boolean(info && info.executable);
  }

  async prepareTransaction(
    feePayerAddress: string,
    instructions: TransactionInstruction[],
  ): Promise<{ transaction: Transaction; messageBytes: Uint8Array }> {
    const feePayer = new PublicKey(feePayerAddress);
    const { blockhash } = await this.connection.getLatestBlockhash('confirmed');
    const tx = new Transaction({ feePayer, recentBlockhash: blockhash });
    for (const ix of instructions) {
      tx.add(ix);
    }
    const messageBytes = new Uint8Array(tx.serializeMessage());
    return { transaction: tx, messageBytes };
  }

  async submitSignedTransaction(
    tx: Transaction,
    signerAddress: string,
    signature: Uint8Array,
  ): Promise<string> {
    tx.addSignature(new PublicKey(signerAddress), toBuffer(signature));
    const raw = tx.serialize();
    const txSig = await this.connection.sendRawTransaction(raw);
    await this.connection.confirmTransaction(txSig, 'confirmed');
    return txSig;
  }
}
