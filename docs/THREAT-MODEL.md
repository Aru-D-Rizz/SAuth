# SAuth Threat Model

| Threat | Mitigation |
|---|---|
| Malicious website requesting unauthorized signature | Independent origin validation + isolated consent UI with explicit Approve/Reject |
| Private key theft | Argon2id + AES-256-GCM encrypted vault; keys isolated from content scripts and web pages |
| Replay attack | Backend-generated 256-bit single-use nonce + short expiration window |
| Cross-site identity correlation | Deterministic domain-separated per-origin Ed25519 keys; root key never shared in ordinary logins |
| Malicious iframe silent auth | Verify `sender.frameId === 0` / explicit top-level origin checks |
| Device theft | Inactivity auto-lock + encrypted vault |
| Recovery abuse | Guardian threshold + recovery nonce/delay on-chain |
| On-chain data leakage | Zero personal data stored in `sauth_registry` |
