export {
  EncryptedPayloadSchema,
  LegacySiteCredentialSchema,
  MemoryStorageBackend,
  ProfileKindSchema,
  VaultPayloadSchema,
  VaultProfileSchema,
  type EncryptedPayload,
  type LegacySiteCredential,
  type ProfileKind,
  type PublicProfileSummary,
  type StorageBackend,
  type VaultPayload,
  type VaultProfile,
  type WalletPublicSummary,
} from './types';

export {
  VaultManager,
  type ApproveAutofillInput,
  type ApproveAutofillResult,
  type AutofillFieldName,
  type AutofillPreparation,
  type ConsentPreparation,
  type RecordConsentInput,
  type RecordConsentResult,
  type VaultManagerOptions,
} from './vault';
