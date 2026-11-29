# SAuth Authentication Protocol v1 (SAP-1)

## Overview

SAP-1 is a stateless, origin-bound challenge-response authentication protocol with user-controlled claim selection (Level 1 selective disclosure).

## Flow

1. **Challenge generation (RP backend):** Generates a cryptographically random 256-bit one-time `nonce`, sets `issued_at` and short `expires_at`, and sends the SAP-1 request via the frontend SDK.
2. **Origin & request validation (Extension background):** Independently determines the requesting tab/frame origin (never trusting self-declared origins), enforces HTTPS (except `localhost` in dev), checks expiration, and validates schemas with `zod`.
3. **Consent (Isolated consent window):** Displays exact requesting origin, selected profile, requested claims, and toggles for which claims to disclose. User explicitly approves or rejects.
4. **Canonical signing (Crypto boundary):** Canonicalizes the presentation payload (binding `protocol`, `issuer`, `audience`, `nonce`, `issued_at`, `expires_at`, and disclosed `claims`) and signs with the origin-specific Ed25519 private key.
5. **Verification (RP backend):** Verifies Ed25519 signature, `audience` match, `nonce` match & single-use replay protection, expiry, and that disclosed claims were requested. Issues its own `HttpOnly`, `SameSite` session cookie.
