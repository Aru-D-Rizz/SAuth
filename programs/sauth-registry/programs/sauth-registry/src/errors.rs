use anchor_lang::prelude::*;

#[error_code]
pub enum SAuthRegistryError {
    #[msg("Identity has been revoked and cannot be modified")]
    IdentityRevoked,
    #[msg("Signer is not the active controller of this identity")]
    UnauthorizedController,
    #[msg("Signer is not a configured recovery guardian")]
    UnauthorizedGuardian,
    #[msg("Invalid controller public key")]
    InvalidController,
    #[msg("Guardians list must contain 1 to 5 unique non-default keys")]
    InvalidGuardians,
    #[msg("Recovery threshold must be between 1 and guardian count")]
    InvalidThreshold,
    #[msg("Recovery delay must be between 0 and 604800 seconds (7 days)")]
    InvalidRecoveryDelay,
    #[msg("Guardian has already approved this recovery proposal")]
    DuplicateApproval,
    #[msg("Recovery proposal has not reached required guardian threshold")]
    ThresholdNotMet,
    #[msg("Recovery proposal timelock delay has not elapsed yet")]
    RecoveryDelayNotElapsed,
    #[msg("Recovery proposal has already been executed")]
    ProposalAlreadyExecuted,
    #[msg("Recovery proposal has been cancelled")]
    ProposalCancelled,
}
