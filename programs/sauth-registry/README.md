# SAuth Registry Anchor Program (`sauth_registry`)

On-chain identity ownership, controller rotation, social recovery, and revocation registry for SAuth on Solana Devnet.

- **Program ID (default Devnet placeholder):** `3ggFLZtbhrtqMYPt1XnNhjV9dvokEqeLFhkUpJwxSEcm`
- **Privacy rule:** Zero personal identity information (no emails, usernames, names, avatars, or per-site keys) is ever stored on-chain.

## Build, Test & Deploy to Devnet

Once Solana CLI and Anchor CLI are installed:

```bash
cd programs/sauth-registry
anchor build
anchor keys sync
anchor build
solana config set --url devnet
solana airdrop 2
anchor deploy --provider.cluster devnet
```

After `anchor keys sync` & `anchor deploy`, paste the deployed Program ID into the **Solana** tab of the SAuth extension (or update `DEFAULT_SAUTH_REGISTRY_PROGRAM_ID` in `packages/solana/src/registry/index.ts`).
