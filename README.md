# SAuth

**Local-first, Solana-backed, self-sovereign identity (SSI) wallet and authentication system.**

> **SAuth — Your identity. Your keys. Your permissions.**

## Overview

SAuth lets users authenticate with participating websites using cryptographically verifiable identities while disclosing only the attributes they explicitly approve.

- **Local-first & zero centralized auth server:** Personal identity data and private keys live exclusively in the user's locally encrypted browser vault.
- **Unlinkable per-website identities:** Each relying party origin receives an independently derived Ed25519 identity keypair derived deterministically from a BIP-39 master seed and profile.
- **Selective disclosure (SAP-1):** Websites request specific claims; users review the exact origin, profile, and claims in an isolated consent screen.
- **Hybrid Solana architecture:** Routine logins are fast, free, and local. Solana Devnet (`sauth_registry`) is reserved for optional identity registration, controller rotation, and guardian-based social recovery.

## Repository Structure

```text
sauth/
├── apps/
│   ├── extension/      # Chrome MV3 extension (WXT + React + TypeScript + Tailwind)
│   └── demo-rp/        # Relying-party demo app (Next.js App Router + TypeScript)
├── packages/
│   ├── crypto/         # BIP-39, SLIP-0010 Ed25519 derivation, AES-256-GCM, signing
│   ├── identity/       # Identity profiles, claim schemas
│   ├── protocol/       # SAP-1 schemas, request/presentation validation & verification
│   ├── sdk/            # Relying-party JavaScript SDK
│   └── storage/        # Encrypted local vault & per-origin permissions
├── programs/
│   └── sauth-registry/ # Solana Anchor registry program (Milestone M4)
├── tests/              # Cross-package integration & security tests
└── docs/               # Architecture, SAP-1 protocol, security, threat model, roadmap
```

## Development

```bash
pnpm install
pnpm typecheck
pnpm test
pnpm build
```

## Deploying `demo-rp` on Vercel

[vercel.json](vercel.json) configures `apps/demo-rp` as a Next.js Vercel service (`/(.*)`).

- Set `SAUTH_DEMO_SESSION_SECRET` (a random 32+ character string) in your Vercel Project Environment Variables so HMAC-signed `HttpOnly` session and challenge cookies verify consistently across serverless instances.
- Test locally with `vercel dev` or `pnpm --filter @sauth/demo-rp dev`.

See [docs/ROADMAP.md](docs/ROADMAP.md) for milestone status and [AGENTS.md](AGENTS.md) for engineering and security rules.
