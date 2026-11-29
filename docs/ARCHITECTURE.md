# SAuth Architecture

## Trust Boundaries

1. **User-controlled environment:** Chrome MV3 extension (`apps/extension`), encrypted local vault (`packages/storage`), and key derivation/signing (`packages/crypto`). Private keys and master seeds never leave this boundary.
2. **Website environment (Relying Party):** Frontend integrating the SAuth SDK (`packages/sdk`) and backend verifying SAP-1 presentations (`packages/protocol`).
3. **Public blockchain (Solana Devnet):** Optional `sauth_registry` Anchor program storing only root public keys, status, key version, and guardian recovery configuration—never personal claims or login events.

## Identity Hierarchy

```text
BIP-39 Recovery Phrase
  └─ Master Seed (64 bytes)
       ├─ Encrypted Local Vault (AES-256-GCM, Argon2id key derivation)
       └─ Profile Key Derivation (SLIP-0010 Ed25519)
            ├─ Personal
            ├─ Professional
            └─ Anonymous
                 └─ Website-Specific Derivation (canonical origin -> deterministic hardened indices)
                      ├─ https://site-a.example -> Ed25519 keypair A
                      └─ https://site-b.example -> Ed25519 keypair B
```

## Hybrid Authentication Principle

Routine logins are executed locally via SAP-1 challenge-response signatures without blockchain transactions or centralized SAuth servers. Solana Devnet transactions are only used for identity registration, controller updates, and social recovery.
