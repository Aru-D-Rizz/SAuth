# SAuth Agent Rules

1. Never implement custom cryptographic algorithms. Always use maintained, audited libraries (`@noble/curves`, `@noble/hashes`, `@scure/bip39`, `slipped10`/SLIP-0010 Ed25519, Web Crypto API).
2. Never expose private keys, master seeds, mnemonics, or vault unlock passwords outside the `packages/crypto` / isolated vault boundary. Never expose them to content scripts, `window.postMessage`, relying parties, or logs.
3. Never put personal identity information (email, username, full name, phone, profile picture, or full identity profiles) on-chain.
4. Every authentication request must be strictly origin-bound (`sender.tab`, frame, and origin verified independently by the extension).
5. Every signature and claim disclosure must be explicitly user-approved via the isolated consent UI.
6. All protocol messages and schemas (SAP-1) must be runtime-validated with `zod`.
7. Every cryptographic function and protocol rule must have unit tests.
8. Do not implement future phases before the current milestone passes its acceptance criteria.
9. Keep authentication local-first and independent of Solana transactions; blockchain transactions are reserved for optional registry, controller updates, and recovery.
