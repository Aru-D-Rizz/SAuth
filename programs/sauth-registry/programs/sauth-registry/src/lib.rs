use anchor_lang::prelude::*;

pub mod errors;
pub mod state;

use errors::SAuthRegistryError;
use state::*;

declare_id!("3ggFLZtbhrtqMYPt1XnNhjV9dvokEqeLFhkUpJwxSEcm");

#[program]
pub mod sauth_registry {
    use super::*;

    /// Registers a new root identity PDA derived from `root_owner`.
    pub fn initialize_identity(ctx: Context<InitializeIdentity>) -> Result<()> {
        let now = Clock::get()?.unix_timestamp;
        let identity = &mut ctx.accounts.identity;
        identity.root_owner = ctx.accounts.root_owner.key();
        identity.controller = ctx.accounts.root_owner.key();
        identity.recovery_config = Pubkey::default();
        identity.key_version = 1;
        identity.status = IdentityStatus::Active;
        identity.created_at = now;
        identity.updated_at = now;
        identity.bump = ctx.bumps.identity;
        Ok(())
    }

    /// Rotates the active controller key (must be signed by the current controller).
    pub fn update_controller(
        ctx: Context<UpdateController>,
        new_controller: Pubkey,
    ) -> Result<()> {
        let identity = &mut ctx.accounts.identity;
        require!(
            identity.status == IdentityStatus::Active,
            SAuthRegistryError::IdentityRevoked
        );
        require!(
            new_controller != Pubkey::default() && new_controller != identity.controller,
            SAuthRegistryError::InvalidController
        );

        identity.controller = new_controller;
        identity.key_version = identity.key_version.saturating_add(1);
        identity.updated_at = Clock::get()?.unix_timestamp;
        Ok(())
    }

    /// Configures or updates trusted social recovery guardians, threshold, and optional delay.
    pub fn configure_recovery(
        ctx: Context<ConfigureRecovery>,
        guardians: Vec<Pubkey>,
        threshold: u8,
        recovery_delay_secs: i64,
    ) -> Result<()> {
        let identity = &mut ctx.accounts.identity;
        require!(
            identity.status == IdentityStatus::Active,
            SAuthRegistryError::IdentityRevoked
        );

        let identity_key = identity.key();
        validate_guardians_and_threshold(
            &guardians,
            threshold,
            recovery_delay_secs,
            &identity_key,
        )?;

        let config = &mut ctx.accounts.recovery_config;
        if config.identity == Pubkey::default() {
            config.identity = identity_key;
            config.recovery_nonce = 0;
            config.bump = ctx.bumps.recovery_config;
        }
        config.guardians = guardians;
        config.threshold = threshold;
        config.recovery_delay_secs = recovery_delay_secs;

        identity.recovery_config = config.key();
        identity.updated_at = Clock::get()?.unix_timestamp;
        Ok(())
    }

    /// Starts a recovery proposal to rotate the identity controller (must be proposed by a guardian).
    pub fn propose_recovery(
        ctx: Context<ProposeRecovery>,
        new_controller: Pubkey,
    ) -> Result<()> {
        let identity = &ctx.accounts.identity;
        require!(
            identity.status == IdentityStatus::Active,
            SAuthRegistryError::IdentityRevoked
        );
        require!(
            new_controller != Pubkey::default() && new_controller != identity.controller,
            SAuthRegistryError::InvalidController
        );

        let config = &mut ctx.accounts.recovery_config;
        let proposer_key = ctx.accounts.proposer.key();
        require!(
            config.guardians.contains(&proposer_key),
            SAuthRegistryError::UnauthorizedGuardian
        );

        let next_nonce = config.recovery_nonce.saturating_add(1);
        config.recovery_nonce = next_nonce;

        let now = Clock::get()?.unix_timestamp;
        let proposal = &mut ctx.accounts.proposal;
        proposal.identity = identity.key();
        proposal.new_controller = new_controller;
        proposal.proposer = proposer_key;
        proposal.approvals = vec![proposer_key];
        proposal.nonce = next_nonce;
        proposal.proposed_at = now;
        proposal.executable_after = now.saturating_add(config.recovery_delay_secs);
        proposal.executed = false;
        proposal.cancelled = false;
        proposal.bump = ctx.bumps.proposal;

        Ok(())
    }

    /// Adds a guardian approval to an open recovery proposal.
    pub fn approve_recovery(ctx: Context<ApproveRecovery>) -> Result<()> {
        let identity = &ctx.accounts.identity;
        require!(
            identity.status == IdentityStatus::Active,
            SAuthRegistryError::IdentityRevoked
        );

        let config = &ctx.accounts.recovery_config;
        let guardian_key = ctx.accounts.guardian.key();
        require!(
            config.guardians.contains(&guardian_key),
            SAuthRegistryError::UnauthorizedGuardian
        );

        let proposal = &mut ctx.accounts.proposal;
        require!(
            !proposal.executed,
            SAuthRegistryError::ProposalAlreadyExecuted
        );
        require!(!proposal.cancelled, SAuthRegistryError::ProposalCancelled);
        require!(
            !proposal.approvals.contains(&guardian_key),
            SAuthRegistryError::DuplicateApproval
        );

        proposal.approvals.push(guardian_key);
        Ok(())
    }

    /// Executes controller rotation once the guardian threshold and timelock delay are satisfied.
    pub fn execute_recovery(ctx: Context<ExecuteRecovery>) -> Result<()> {
        let now = Clock::get()?.unix_timestamp;
        let identity = &mut ctx.accounts.identity;
        let config = &ctx.accounts.recovery_config;
        let proposal = &mut ctx.accounts.proposal;

        validate_proposal_executable(proposal, config, identity, now)?;

        identity.controller = proposal.new_controller;
        identity.key_version = identity.key_version.saturating_add(1);
        identity.updated_at = now;
        proposal.executed = true;
        Ok(())
    }

    /// Allows the active controller to cancel a pending recovery proposal during the delay window.
    pub fn cancel_recovery(ctx: Context<CancelRecovery>) -> Result<()> {
        let proposal = &mut ctx.accounts.proposal;
        require!(
            !proposal.executed,
            SAuthRegistryError::ProposalAlreadyExecuted
        );
        require!(!proposal.cancelled, SAuthRegistryError::ProposalCancelled);
        proposal.cancelled = true;
        Ok(())
    }

    /// Permanently revokes an identity and records a numeric reason code on-chain.
    pub fn revoke_identity(ctx: Context<RevokeIdentity>, reason_code: u8) -> Result<()> {
        let now = Clock::get()?.unix_timestamp;
        let identity = &mut ctx.accounts.identity;
        require!(
            identity.status == IdentityStatus::Active,
            SAuthRegistryError::IdentityRevoked
        );

        identity.status = IdentityStatus::Revoked;
        identity.updated_at = now;

        let revocation = &mut ctx.accounts.revocation_record;
        revocation.identity = identity.key();
        revocation.revoked_by = ctx.accounts.controller.key();
        revocation.reason_code = reason_code;
        revocation.revoked_at = now;
        revocation.bump = ctx.bumps.revocation_record;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct InitializeIdentity<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    pub root_owner: Signer<'info>,
    #[account(
        init,
        payer = payer,
        space = 8 + IdentityRegistry::INIT_SPACE,
        seeds = [IDENTITY_SEED, root_owner.key().as_ref()],
        bump
    )]
    pub identity: Account<'info, IdentityRegistry>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct UpdateController<'info> {
    pub controller: Signer<'info>,
    #[account(
        mut,
        has_one = controller @ SAuthRegistryError::UnauthorizedController,
        seeds = [IDENTITY_SEED, identity.root_owner.as_ref()],
        bump = identity.bump
    )]
    pub identity: Account<'info, IdentityRegistry>,
}

#[derive(Accounts)]
pub struct ConfigureRecovery<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    pub controller: Signer<'info>,
    #[account(
        mut,
        has_one = controller @ SAuthRegistryError::UnauthorizedController,
        seeds = [IDENTITY_SEED, identity.root_owner.as_ref()],
        bump = identity.bump
    )]
    pub identity: Account<'info, IdentityRegistry>,
    #[account(
        init_if_needed,
        payer = payer,
        space = 8 + RecoveryConfig::INIT_SPACE,
        seeds = [RECOVERY_SEED, identity.key().as_ref()],
        bump
    )]
    pub recovery_config: Account<'info, RecoveryConfig>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ProposeRecovery<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    pub proposer: Signer<'info>,
    #[account(
        seeds = [IDENTITY_SEED, identity.root_owner.as_ref()],
        bump = identity.bump
    )]
    pub identity: Account<'info, IdentityRegistry>,
    #[account(
        mut,
        has_one = identity,
        seeds = [RECOVERY_SEED, identity.key().as_ref()],
        bump = recovery_config.bump
    )]
    pub recovery_config: Account<'info, RecoveryConfig>,
    #[account(
        init,
        payer = payer,
        space = 8 + RecoveryProposal::INIT_SPACE,
        seeds = [PROPOSAL_SEED, identity.key().as_ref(), &(recovery_config.recovery_nonce + 1).to_le_bytes()],
        bump
    )]
    pub proposal: Account<'info, RecoveryProposal>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ApproveRecovery<'info> {
    pub guardian: Signer<'info>,
    #[account(
        seeds = [IDENTITY_SEED, identity.root_owner.as_ref()],
        bump = identity.bump
    )]
    pub identity: Account<'info, IdentityRegistry>,
    #[account(
        has_one = identity,
        seeds = [RECOVERY_SEED, identity.key().as_ref()],
        bump = recovery_config.bump
    )]
    pub recovery_config: Account<'info, RecoveryConfig>,
    #[account(
        mut,
        has_one = identity,
        seeds = [PROPOSAL_SEED, identity.key().as_ref(), &proposal.nonce.to_le_bytes()],
        bump = proposal.bump
    )]
    pub proposal: Account<'info, RecoveryProposal>,
}

#[derive(Accounts)]
pub struct ExecuteRecovery<'info> {
    #[account(
        mut,
        seeds = [IDENTITY_SEED, identity.root_owner.as_ref()],
        bump = identity.bump
    )]
    pub identity: Account<'info, IdentityRegistry>,
    #[account(
        has_one = identity,
        seeds = [RECOVERY_SEED, identity.key().as_ref()],
        bump = recovery_config.bump
    )]
    pub recovery_config: Account<'info, RecoveryConfig>,
    #[account(
        mut,
        has_one = identity,
        seeds = [PROPOSAL_SEED, identity.key().as_ref(), &proposal.nonce.to_le_bytes()],
        bump = proposal.bump
    )]
    pub proposal: Account<'info, RecoveryProposal>,
}

#[derive(Accounts)]
pub struct CancelRecovery<'info> {
    pub controller: Signer<'info>,
    #[account(
        has_one = controller @ SAuthRegistryError::UnauthorizedController,
        seeds = [IDENTITY_SEED, identity.root_owner.as_ref()],
        bump = identity.bump
    )]
    pub identity: Account<'info, IdentityRegistry>,
    #[account(
        mut,
        has_one = identity,
        seeds = [PROPOSAL_SEED, identity.key().as_ref(), &proposal.nonce.to_le_bytes()],
        bump = proposal.bump
    )]
    pub proposal: Account<'info, RecoveryProposal>,
}

#[derive(Accounts)]
pub struct RevokeIdentity<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    pub controller: Signer<'info>,
    #[account(
        mut,
        has_one = controller @ SAuthRegistryError::UnauthorizedController,
        seeds = [IDENTITY_SEED, identity.root_owner.as_ref()],
        bump = identity.bump
    )]
    pub identity: Account<'info, IdentityRegistry>,
    #[account(
        init,
        payer = payer,
        space = 8 + RevocationRecord::INIT_SPACE,
        seeds = [REVOCATION_SEED, identity.key().as_ref()],
        bump
    )]
    pub revocation_record: Account<'info, RevocationRecord>,
    pub system_program: Program<'info, System>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_guardian_configuration_constraints() {
        let id_key = Pubkey::new_unique();
        let g1 = Pubkey::new_unique();
        let g2 = Pubkey::new_unique();
        let g3 = Pubkey::new_unique();

        assert!(validate_guardians_and_threshold(&[g1, g2, g3], 2, 0, &id_key).is_ok());
        // Empty or duplicate guardians fail
        assert!(validate_guardians_and_threshold(&[], 1, 0, &id_key).is_err());
        assert!(validate_guardians_and_threshold(&[g1, g1], 1, 0, &id_key).is_err());
        // Threshold 0 or > len fails
        assert!(validate_guardians_and_threshold(&[g1, g2], 0, 0, &id_key).is_err());
        assert!(validate_guardians_and_threshold(&[g1, g2], 3, 0, &id_key).is_err());
        // Negative or > 7-day delay fails
        assert!(validate_guardians_and_threshold(&[g1, g2], 2, -1, &id_key).is_err());
        assert!(
            validate_guardians_and_threshold(&[g1, g2], 2, MAX_RECOVERY_DELAY_SECS + 1, &id_key)
                .is_err()
        );
    }

    #[test]
    fn enforces_threshold_timelock_revocation_and_cancellation() {
        let root = Pubkey::new_unique();
        let new_ctrl = Pubkey::new_unique();
        let g1 = Pubkey::new_unique();
        let g2 = Pubkey::new_unique();
        let g3 = Pubkey::new_unique();
        let id_key = Pubkey::new_unique();

        let mut identity = IdentityRegistry {
            root_owner: root,
            controller: root,
            recovery_config: Pubkey::new_unique(),
            key_version: 1,
            status: IdentityStatus::Active,
            created_at: 100,
            updated_at: 100,
            bump: 255,
        };

        let config = RecoveryConfig {
            identity: id_key,
            guardians: vec![g1, g2, g3],
            threshold: 2,
            recovery_nonce: 1,
            recovery_delay_secs: 60,
            bump: 254,
        };

        let mut proposal = RecoveryProposal {
            identity: id_key,
            new_controller: new_ctrl,
            proposer: g1,
            approvals: vec![g1],
            nonce: 1,
            proposed_at: 200,
            executable_after: 260,
            executed: false,
            cancelled: false,
            bump: 253,
        };

        // Below threshold (1 of 2) fails
        assert!(validate_proposal_executable(&proposal, &config, &identity, 300).is_err());

        // Add second approval, but timelock not elapsed fails
        proposal.approvals.push(g2);
        assert!(validate_proposal_executable(&proposal, &config, &identity, 250).is_err());

        // Threshold + delay met succeeds
        assert!(validate_proposal_executable(&proposal, &config, &identity, 260).is_ok());

        // Revoked identity blocks execution
        identity.status = IdentityStatus::Revoked;
        assert!(validate_proposal_executable(&proposal, &config, &identity, 260).is_err());

        // Cancelled or already executed proposal fails
        identity.status = IdentityStatus::Active;
        proposal.cancelled = true;
        assert!(validate_proposal_executable(&proposal, &config, &identity, 260).is_err());
        proposal.cancelled = false;
        proposal.executed = true;
        assert!(validate_proposal_executable(&proposal, &config, &identity, 260).is_err());
    }
}
