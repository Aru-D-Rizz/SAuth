![SAuth Banner](docs/assets/sauth-banner.png)

# SAuth

**Local-first, Solana-backed, self-sovereign identity (SSI) wallet and authentication system.**

> **SAuth — Your identity. Your keys. Your permissions.**

## Overview

SAuth lets users authenticate with participating websites using cryptographically verifiable identities while disclosing only the attributes they explicitly approve.

- **Local-first & zero centralized auth server:** Personal identity data and private keys live exclusively in the user's locally encrypted browser vault (Argon2id + AES-256-GCM).
- **Unlinkable per-website identities:** Each relying party origin receives an independently derived SLIP-0010 Ed25519 identity keypair derived deterministically from a BIP-39 master seed and profile.
- **Selective disclosure (SAP-1):** Websites request specific claims; users review the exact origin, profile, and claims (including optional uploaded profile avatar) in an isolated consent window.
- **Legacy form autofill (non-SAuth sites):** Detects signup/login forms on standard websites and offers an explicit user-approved **Fill with SAuth** option that generates and stores unique per-site passwords encrypted at rest.
- **Hybrid Solana architecture:** Routine logins are fast, free, and local. Solana Devnet (`sauth_registry`, Milestone M4) is reserved for optional identity registration, controller rotation, and guardian-based social recovery.

## Repository Structure

```text
sauth/
├── apps/
│   ├── extension/      # Chrome MV3 extension (WXT + React + TypeScript)
│   └── demo-rp/        # Relying-party demo app & legacy autofill playground (Next.js App Router)
├── packages/
│   ├── crypto/         # BIP-39, SLIP-0010 Ed25519 derivation, Argon2id + AES-256-GCM, password generator, signing
│   ├── identity/       # Identity profiles, safe image & claim schemas, permission audit types
│   ├── protocol/       # SAP-1 schemas, canonicalization, challenge/presentation validation & verification
│   ├── sdk/            # Relying-party browser & server JavaScript SDK
│   └── storage/        # Encrypted local vault, per-origin permissions & legacy autofill credentials
├── programs/
│   └── sauth-registry/ # Solana Anchor registry program (Milestone M4)
├── docs/               # Architecture, SAP-1 protocol, security, threat model, roadmap
├── vercel.json         # Vercel Services deployment manifest for demo-rp
└── AGENTS.md           # Engineering and cryptographic safety rules
```

## Quick Start & Verification

```bash
pnpm install
pnpm typecheck
pnpm lint
pnpm test
pnpm build
```

## Testing the App End-to-End

### 1. Load the Chrome Extension

1. Build the extension (`pnpm --filter @sauth/extension build`).
2. Open `chrome://extensions` in Google Chrome and enable **Developer mode**.
3. Click **Load unpacked** and select the exact built folder:
   ```text
   apps/extension/.output/chrome-mv3
   ```
   *(Do not select `apps/extension` or `apps/extension/.output`—select the inner `chrome-mv3` folder containing `manifest.json`.)*
4. Pin **SAuth** to your Chrome toolbar.

### 2. Set Up Your Wallet & Profile

1. Click the **SAuth** toolbar icon → **Create New Wallet** (or **Import Recovery Phrase**).
2. Back up the 12-word BIP-39 phrase, verify the 3 requested words, and set (or generate) your vault unlock password.
3. On the **Identities** tab, switch between **Personal**, **Professional**, and **Anonymous**, or create custom profiles.
4. Open the **Profile** tab to set **Full Name**, **Username**, **Email**, upload a **Profile Picture** (resized locally to 128×128 under 64 KB), and optionally generate/save a local legacy password.

### 3. Test SAuth-Native Login (`Continue with SAuth`)

Start the demo relying party locally (or open your deployed Vercel URL):

```bash
pnpm --filter @sauth/demo-rp dev
```

1. Open `http://localhost:3000` in Chrome (confirm **● SAuth Extension Ready** appears).
2. Select requested claims (including `Profile Picture URL` if you uploaded an avatar) and click **Continue with SAuth**.
3. In the isolated **SAuth Consent** popup window, choose which claims to disclose and click **Approve**.
4. Verify the authenticated session displays your per-origin `did:sauth:...` identity and only the claims you approved.
5. Check the **Sites** tab in the extension popup to inspect permission history or click **Revoke**.

### 4. Test Legacy Signup & Login Form Autofill (`Fill with SAuth`)

- **Built-in local playground:** Open `http://localhost:3000/legacy-signup` (or `/legacy-signup` on your Vercel deployment) and switch between **Signup Form** and **Login Form**.
- **Public websites:** Open any `https://` signup or login page (for example, `https://github.com/signup`, `https://github.com/login`, or any standard email/password form).
- Click the **Fill with SAuth** badge injected next to the password input, review the detected fields in the isolated **SAuth Form Autofill** window, and click **Approve & Fill** (SAuth automatically generates and saves a unique 20-character password per site encrypted in your vault).

## Deploying `demo-rp` on Vercel

[vercel.json](vercel.json) configures `apps/demo-rp` as a Next.js Vercel service (`/(.*)`).

- Set `SAUTH_DEMO_SESSION_SECRET` (a random 32+ character string) in your Vercel Project Environment Variables so HMAC-signed `HttpOnly` session and challenge cookies verify consistently across serverless instances.
- Test locally with `vercel dev` or `pnpm --filter @sauth/demo-rp dev`.

See [docs/ROADMAP.md](docs/ROADMAP.md) for milestone status and [AGENTS.md](AGENTS.md) for engineering and security rules.
