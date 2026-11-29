# SAuth Security Guidelines

- **No custom cryptography:** Use `@noble/curves`, `@noble/hashes`, `@scure/bip39`, verified SLIP-0010 Ed25519 derivation, Argon2id, and Web Crypto AES-256-GCM.
- **Key isolation:** Private keys, mnemonics, seeds, and passwords never cross into content scripts, `window.postMessage`, relying-party pages, or logs.
- **Origin verification:** Always derive the caller's origin from `sender.tab` / `sender.origin` in the background service worker, never from payload `client_id` alone.
- **Isolated consent:** Signatures only happen after explicit user approval in an isolated extension page (`consent.html`).
- **Auto-lock & MV3 persistence:** Never keep unencrypted secrets in long-lived globals without inactivity lock; persist only encrypted vault state in `chrome.storage.local`.
- **On-chain privacy:** Never store usernames, emails, names, avatars, or per-site public keys on Solana.
