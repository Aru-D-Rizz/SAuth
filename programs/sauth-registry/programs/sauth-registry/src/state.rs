use anchor_lang::prelude::*;

use crate::errors::SAuthRegistryError;

pub const MAX_GUARDIANS: usize = 5;
pub const MAX_RECOVERY_DELAY_SECS: i64 = 7 * 24 * 60 * 60; // 7 days

pub const IDENTITY_SEED: &[u8] = b"identity";
pub const RECOVERY_SEED: &[u8] = b"recovery";
pub const PROPOSAL_SEED: &[u8] = b"proposal";
pub const REVOCATION_SEED: &[u8] = b"revocation";

#[derive(AnchorSerialize, AnchorDeserialize, Clone, Copy, PartialEq, Eq, InitSpace, Debug)]
pub enum IdentityStatus {
    Active = 0,
    Revoked = 1,
}

/// Public root identity ownership record. Never stores PII, emails, names, or site keys.
#[account]
#[derive(InitSpace)]
pub struct IdentityRegistry {
    pub root_owner: Pubkey,
    pub controller: Pubkey,
    pub recovery_config: Pubkey,
    pub key_version: u32,
    pub status: IdentityStatus,
    pub created_at: i64,
    pub updated_at: i64,
    pub bump: u8,
}

/// Guardian configuration for social recovery controller rotation.
#[account]
#[derive(InitSpace)]
pub struct RecoveryConfig {
    pub identity: Pubkey,
    #[max_len(5)]
    pub guardians: Vec<Pubkey>,
    pub threshold: u8,
    pub recovery_nonce: u64,
    pub recovery_delay_secs: i64,
    pub bump: u8,
}

/// Pending guardian-approved controller rotation proposal.
#[account]
#[derive(InitSpace)]
pub struct RecoveryProposal {
    pub identity: Pubkey,
    pub new_controller: Pubkey,
    pub proposer: Pubkey,
    #[max_len(5)]
    pub approvals: Vec<Pubkey>,
    pub nonce: u64,
    pub proposed_at: i64,
    pub executable_after: i64,
    pub executed: bool,
    pub cancelled: bool,
    pub bump: u8,
}

/// Minimal revocation marker with numeric reason code only (no free-text PII).
#[account]
#[derive(InitSpace)]
pub struct RevocationRecord {
    pub identity: Pubkey,
    pub revoked_by: Pubkey,
    pub reason_code: u8,
    pub revoked_at: i64,
    pub bump: u8,
}

pub fn validate_guardians_and_threshold(
    guardians: &[Pubkey],
    threshold: u8,
    recovery_delay_secs: i64,
    identity_key: &Pubkey,
) -> Result<()> {
    require!(
        !guardians.is_empty() && guardians.len() <= MAX_GUARDIANS,
        SAuthRegistryError::InvalidGuardians
    );
    require!(
        threshold >= 1 && (threshold as usize) <= guardians.len(),
        SAuthRegistryError::InvalidThreshold
    );
    require!(
        (0..=MAX_RECOVERY_DELAY_SECS).contains(&recovery_delay_secs),
        SAuthRegistryError::InvalidRecoveryDelay
    );

    for (idx, g) in guardians.iter().enumerate() {
        require!(
            *g != Pubkey::default() && g != identity_key,
            SAuthRegistryError::InvalidGuardians
        );
        for other in &guardians[(idx + 1)..] {
            require!(g != other, SAuthRegistryError::InvalidGuardians);
        }
    }

    Ok(())
}

pub fn validate_proposal_executable(
    proposal: &RecoveryProposal,
    config: &RecoveryConfig,
    identity: &IdentityRegistry,
    now_ts: i64,
) -> Result<()> {
    require!(
        identity.status == IdentityStatus::Active,
        SAuthRegistryError::IdentityRevoked
    );
    require!(
        !proposal.executed,
        SAuthRegistryError::ProposalAlreadyExecuted
    );
    require!(!proposal.cancelled, SAuthRegistryError::ProposalCancelled);
    require!(
        proposal.approvals.len() >= config.threshold as usize,
        SAuthRegistryError::ThresholdNotMet
    );
    require!(
        now_ts >= proposal.executable_after,
        SAuthRegistryError::RecoveryDelayNotElapsed
    );
    Ok(())
}
