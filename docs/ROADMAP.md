# SAuth MVP Roadmap

- [x] **M0 — Repository and foundations:** PNPM + Turborepo monorepo, WXT Chrome MV3 extension, Next.js demo RP, Vitest, ESLint, TypeScript, `AGENTS.md`, docs.
- [x] **M1 — Wallet and key management:** BIP-39 mnemonic & confirmation, SLIP-0010 Ed25519 master/profile/origin key derivation, Argon2id + AES-256-GCM vault, unlock/auto-lock, profile creation & switching.
- [x] **M2 — Identity and permissions:** Profile & claim schemas, credential vault, claim CRUD, origin mapping, consent UI, permission history & revocation.
- [ ] **M3 — Authentication protocol (SAP-1):** SAP-1 schemas, challenge generation, secure extension messaging, canonical signing, RP backend verification, nonce replay guard, SDK, demo-rp integration.
- [ ] **M4 — Solana registry:** `sauth_registry` Anchor program, Devnet deployment & integration tests.
- [ ] **M5 — Recovery and security:** Mnemonic restore, encrypted vault export/import, social recovery, security acceptance test suite.
- [ ] **M6 — Demo and release:** Polished UI, docs, reproducible end-to-end demo.
