use solana_program::{
    account_info::{next_account_info, AccountInfo},
    entrypoint::ProgramResult,
    msg,
    program::invoke,
    program::invoke_signed,
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction,
    sysvar::{clock::Clock, Sysvar},
};

/// Verify the token program is the real SPL Token program.
/// CRITICAL: Without this check, an attacker can pass a fake token program,
/// receive PDA signer authority via invoke_signed, and drain the vault.
fn verify_token_program(token_program: &AccountInfo) -> ProgramResult {
    if *token_program.key != crate::spl_token::id() {
        msg!("Error: invalid token program {}", token_program.key);
        return Err(ProgramError::IncorrectProgramId);
    }
    Ok(())
}

/// Create a program-owned PDA at `target`, robust to an attacker having pre-funded the
/// (deterministic) address with lamports.
///
/// A bare `system_instruction::create_account` aborts with `AccountAlreadyInUse` when the
/// destination already holds lamports. Because every PDA address here is deterministic,
/// a griefer could permanently block creation by sending 1 lamport to the address (a plain
/// `transfer`, which needs no signature from the destination). The *only* state a third
/// party can force on a not-yet-created PDA is `(lamports >= 0, data empty, System-owned)`:
/// they cannot `allocate`/`assign`/`create_account` it, because all three require the PDA
/// itself to sign, and only this program can produce that signature via `invoke_signed`
/// over the seeds. So:
///   - unfunded (lamports == 0): a single `create_account` (identical to the old behavior).
///   - pre-funded: top up to rent-exemption if short, then `allocate` then `assign`. The
///     order matters — `allocate` requires the account to still be System-owned, and
///     `assign` hands ownership to this program, so `allocate` MUST precede `assign`.
///
/// `allocate` zero-fills the data, so an adopted account is byte-identical to a freshly
/// created one. `need - have` is computed only under `have < need`, so it cannot underflow;
/// surplus lamports (over-funding) are simply retained by the PDA. `payer` must be a
/// transaction signer (the `transfer` uses a plain `invoke`); `signer_seeds` are the PDA
/// seeds incl. bump (used by every `invoke_signed`). Any sub-step error reverts the whole
/// transaction, so no half-created account can persist. Callers must run the
/// wrong-owner-with-data guard and the PDA address-binding check first.
fn create_or_adopt_pda<'a>(
    target: &AccountInfo<'a>,
    payer: &AccountInfo<'a>,
    system_program: &AccountInfo<'a>,
    owner: &Pubkey,
    space: usize,
    signer_seeds: &[&[u8]],
) -> ProgramResult {
    let rent = Rent::get()?;
    let need = rent.minimum_balance(space);

    if target.lamports() == 0 {
        // Pristine address — single atomic create_account (unchanged fast path).
        invoke_signed(
            &system_instruction::create_account(payer.key, target.key, need, space as u64, owner),
            &[payer.clone(), target.clone(), system_program.clone()],
            &[signer_seeds],
        )?;
        return Ok(());
    }

    // Pre-funded address (the squat case): the account is still System-owned with zero
    // data (a griefer can only have transferred lamports), so finish the create manually.
    let have = target.lamports();
    if have < need {
        // Top up the rent shortfall only. payer signs the tx, so a plain invoke suffices.
        invoke(
            &system_instruction::transfer(payer.key, target.key, need - have),
            &[payer.clone(), target.clone(), system_program.clone()],
        )?;
    }
    invoke_signed(
        &system_instruction::allocate(target.key, space as u64),
        &[target.clone(), system_program.clone()],
        &[signer_seeds],
    )?;
    invoke_signed(
        &system_instruction::assign(target.key, owner),
        &[target.clone(), system_program.clone()],
        &[signer_seeds],
    )?;
    Ok(())
}

/// Upper bound on cooldown_slots (~1 year at ~2.5 slots/sec ≈ 78.84M slots). Long
/// enough for any realistic withdrawal cooldown, but finite so an admin cannot set
/// cooldown_slots = u64::MAX (via InitPool/UpdateConfig) and permanently lock
/// withdrawals — `clock.slot` would never reach the saturating deadline (#121).
const MAX_COOLDOWN_SLOTS: u64 = 78_840_000;

/// Minimum delay before a proposed cooldown increase takes effect (≈48 hours at 2.5 slots/sec).
///
/// N-2 — Timelock (#242). The capital-LOCK vector is a `cooldown_slots` INCREASE: a
/// compromised admin could set cooldown = MAX_COOLDOWN_SLOTS (~1 year) in a single
/// UpdateConfig tx and lock LP withdrawals. That increase is now IMPLEMENTED as a
/// two-phase timelock — ProposeCooldownIncrease (tag 7) records the pending value and
/// proposal slot in StakePool (`pending_cooldown_slots` / `cooldown_proposed_at_slot`,
/// stored in the previously-free `_reserved[10..26]` — no struct-size change / version
/// bump), and CommitCooldownIncrease (tag 8) applies it only after TIMELOCK_SLOTS have
/// elapsed, giving LP holders a guaranteed ≥48h exit window. CancelCooldownIncrease
/// (tag 9) withdraws a pending proposal. UpdateConfig now REJECTS a cooldown increase
/// (`CooldownIncreaseRequiresTimelock`); decreases (LP-friendly) and `deposit_cap`
/// changes remain immediate.
///
/// FlushToInsurance and SetMarketResolved are intentionally NOT timelocked: flush moves
/// collateral into the PDA-custodied insurance fund (recoverable via ReturnInsurance,
/// and guarded by #227 vault-ownership + #229 post-resolve block — it is not an
/// admin-extractable drain), and resolution is a one-way operational action. Delaying
/// either would trade real operational liveness for no capital-lock protection beyond
/// what the cooldown timelock already provides.
pub const TIMELOCK_SLOTS: u64 = 432_000; // ~48 hours at 2.5 slots/sec

/// #242: returns whether the timelock window has elapsed for a proposal made at slot
/// `proposed_at`, given the current slot `now` and `timelock_slots`. Pure + checked
/// (a `proposed_at + timelock_slots` overflow ⇒ `Err`, never a panic). The caller is
/// responsible for confirming an active proposal (`proposed_at != 0`) before calling.
pub fn timelock_window_elapsed(
    proposed_at: u64,
    timelock_slots: u64,
    now: u64,
) -> Result<bool, ProgramError> {
    let earliest = proposed_at
        .checked_add(timelock_slots)
        .ok_or(StakeError::Overflow)?;
    Ok(now >= earliest)
}

/// Upper bound on `hwm_floor_bps` (90%). The high-water-mark floor is a per-epoch
/// drain RATE LIMITER, not a withdrawal kill switch. At 10_000 (100%) the floor
/// equals the full water mark, and because `refresh_hwm` keeps the mark at or above
/// current TVL (and re-anchors it to current TVL on every new epoch), ANY positive
/// withdrawal lands below the floor — a permanent, pool-wide withdrawal freeze that
/// even survives epoch rollover. Capping strictly below 100% guarantees the floor is
/// always below the mark; 90% in particular keeps at least 10% of peak TVL
/// withdrawable per epoch, so the feature stays a rate limiter while still allowing a
/// very aggressive anti-drain posture. This mirrors `MAX_COOLDOWN_SLOTS` (#121),
/// which finitely bounds the cooldown for the same "an admin must never be able to
/// permanently lock withdrawals" reason.
const MAX_HWM_FLOOR_BPS: u16 = 9_000;

/// Pool PDA account index in the InitPool-compatible account layout:
/// admin=0, slab=1, pool_pda=2.
const INIT_POOL_POOL_PDA_INDEX: usize = 2;

/// Validate cooldown_slots parameter: must be > 0 to enforce cooldown, and bounded
/// above so it cannot be used to permanently freeze withdrawals.
fn validate_cooldown_slots(cooldown_slots: u64) -> ProgramResult {
    if cooldown_slots == 0 {
        msg!("Invalid cooldown_slots: cannot be 0 (would disable cooldown protection)");
        return Err(ProgramError::InvalidArgument);
    }
    if cooldown_slots > MAX_COOLDOWN_SLOTS {
        msg!("Invalid cooldown_slots: exceeds maximum (~1 year of slots); would permanently lock withdrawals");
        return Err(ProgramError::InvalidArgument);
    }
    Ok(())
}

/// Validate HWM floor basis points: must be in range [1, MAX_HWM_FLOOR_BPS].
///
/// The upper bound is strictly below 100% (10_000): a 100% floor would equal the
/// high-water mark and, because `refresh_hwm` keeps the mark at or above current TVL
/// each epoch, would permanently freeze every withdrawal. Bounding it below 100%
/// keeps the floor a per-epoch drain rate limiter that always leaves exit headroom.
fn validate_hwm_floor_bps(hwm_floor_bps: u16) -> ProgramResult {
    if hwm_floor_bps == 0 || hwm_floor_bps > MAX_HWM_FLOOR_BPS {
        msg!(
            "Invalid hwm_floor_bps: must be 1-{}, got {}",
            MAX_HWM_FLOOR_BPS,
            hwm_floor_bps
        );
        return Err(ProgramError::InvalidArgument);
    }
    Ok(())
}

/// Validate that an account is owned by the expected program.
/// Returns InvalidAccount error if ownership doesn't match.
fn validate_account_owner(account: &AccountInfo, expected_owner: &Pubkey) -> ProgramResult {
    if *account.owner != *expected_owner {
        msg!(
            "Error: account {} owned by {}, expected {}",
            account.key,
            account.owner,
            expected_owner
        );
        return Err(StakeError::InvalidAccount.into());
    }
    Ok(())
}

/// Validate stake pool account version for forward compatibility.
/// Currently enforces current version only. In future, can add migration logic.
///
/// C-2 (security review, ACCEPTED — documented here, NOT code-fixed): this program
/// upgrades `STAKE_POOL_SIZE` 352 -> 384 bytes (`StakePool::CURRENT_VERSION` 1 -> 2,
/// see state.rs's `pending_admin` field doc) to add the two-step admin rotation
/// field. Any pre-existing v1 (352-byte) pool account deployed under the OLD
/// program build will read `version() == 1 != CURRENT_VERSION` after this program
/// is deployed over it, and EVERY handler that calls `validate_pool_version` will
/// reject with `StakeError::InvalidAccount` — i.e. this upgrade INTENTIONALLY
/// FREEZES pre-existing 352-byte pools. There is no migration path in this build:
/// the fresh-start cutover decision (see state.rs) is to abandon and reseed rather
/// than write in-place layout-migration code for what is, at time of writing, zero
/// live v1 pools on the deployed lineage.
///
/// OPERATIONAL GATE FOR THE DEPLOY RUNBOOK: if this program is EVER upgraded over
/// an address that already holds live v1 StakePool accounts (352 bytes, e.g. a
/// future re-deploy after pools have been created), those pools MUST be fully
/// drained (all LP withdrawn, all insurance recovered) BEFORE the upgrade lands —
/// once `version() != CURRENT_VERSION`, `Deposit`/`Withdraw`/`FlushToInsurance`/
/// `ReturnInsurance`/`RecoverFlushedInsurance`/`SetMarketResolved`/etc. all hard-
/// reject via this check, and funds already in the pool vault become unreachable
/// through this program's instruction set. "Drain-before-upgrade" is a manual
/// operational precondition this program does NOT enforce or verify on-chain —
/// treat it as a deploy-runbook checklist item, not a code guarantee.
///
/// Same C-2 caveat applies to the v2 -> v3 bump (384 -> 392 bytes,
/// `total_recovered_from_wrapper`, H-1 re-review fix): this build was deployed
/// as a fresh-start reseed with zero live v2 pools, so no in-place migration
/// was written. Any future upgrade over live v2 pools needs the same
/// drain-before-upgrade discipline.
fn validate_pool_version(pool: &StakePool) -> ProgramResult {
    let version = pool.version();
    if version != StakePool::CURRENT_VERSION {
        msg!(
            "Error: pool version {} not supported (current: {})",
            version,
            StakePool::CURRENT_VERSION
        );
        return Err(StakeError::InvalidAccount.into());
    }
    Ok(())
}

/// Validate that an account is writable.
/// Returns InvalidAccount error if account is read-only.
fn validate_account_writable(account: &AccountInfo) -> ProgramResult {
    if !account.is_writable {
        msg!("Error: account {} must be writable", account.key);
        return Err(StakeError::InvalidAccount.into());
    }
    Ok(())
}

/// Validate that an account is NOT empty (has data or is initialized).
/// Returns InvalidAccount error if account is empty and shouldn't be.
fn validate_account_not_empty(account: &AccountInfo) -> ProgramResult {
    if account.data_is_empty() {
        msg!("Error: account {} is empty but expected data", account.key);
        return Err(StakeError::InvalidAccount.into());
    }
    Ok(())
}

/// #211: validate that the LP-mint recipient token account is owned by the
/// depositor (and has the pool's lp_mint). Without this, a deposit can mint LP
/// receipts to a token account the depositor does not control while the deposit
/// record stays keyed to the depositor — stranding the receipt / enabling
/// delegation-griefing. Mirrors the withdraw-side recipient checks.
fn validate_lp_recipient_account(
    user_lp_ata: &AccountInfo,
    expected_lp_mint: &[u8; 32],
    expected_owner: &Pubkey,
) -> ProgramResult {
    if *user_lp_ata.owner != crate::spl_token::id() {
        msg!("Error: user_lp_ata is not owned by the SPL Token program");
        return Err(StakeError::InvalidAccount.into());
    }

    let lp_ata_data = user_lp_ata.try_borrow_data()?;
    if lp_ata_data.len() < crate::spl_token::state::ACCOUNT_LEN {
        return Err(StakeError::InvalidAccount.into());
    }

    let mint_bytes: &[u8; 32] = lp_ata_data[0..32]
        .try_into()
        .map_err(|_| StakeError::InvalidAccount)?;
    if mint_bytes != expected_lp_mint {
        msg!("Error: user_lp_ata mint does not match pool lp_mint");
        return Err(StakeError::InvalidMint.into());
    }

    let owner_bytes: &[u8; 32] = lp_ata_data[32..64]
        .try_into()
        .map_err(|_| StakeError::InvalidAccount)?;
    if owner_bytes != expected_owner.as_ref() {
        msg!("Error: user_lp_ata is not owned by the depositor — delegation/griefing blocked");
        return Err(StakeError::Unauthorized.into());
    }

    Ok(())
}

/// Validate that an account is empty (no data, ready for creation).
/// Returns AlreadyInitialized error if account already has data.
#[allow(dead_code)]
fn validate_account_empty(account: &AccountInfo) -> ProgramResult {
    if !account.data_is_empty() {
        msg!("Error: account {} already initialized", account.key);
        return Err(StakeError::AlreadyInitialized.into());
    }
    Ok(())
}

use crate::cpi;
use crate::error::StakeError;
use crate::instruction::StakeInstruction;
use crate::state::{
    self, derive_vault_authority, StakeDeposit, StakePool, STAKE_DEPOSIT_SIZE, STAKE_POOL_SIZE,
};

// ─────────────────────────────────────────────────────────────────────────
// #199: length-checked bytemuck reinterpretation helpers.
//
// Every handler reinterprets an account's data as a StakePool / StakeDeposit by
// slicing `data[..SIZE]`. A program-owned but undersized account (e.g. an
// attacker's own StakeDeposit PDA, which is STAKE_DEPOSIT_SIZE < STAKE_POOL_SIZE,
// passed where a pool is expected) makes that bare slice PANIC instead of
// returning a clean ProgramError. These helpers centralize the `len() >= SIZE`
// guard so it can never be forgotten at a call site, and use `try_from_bytes` so
// they are also alignment-safe (never panic). Each takes the ALREADY-BORROWED
// slice (from `try_borrow_mut_data()` / `try_borrow_data()`), so the RefMut/Ref
// guard stays at the call site and the returned reference borrows that slice for
// the same scope — identical codegen to the previous inline form on the happy
// path, with an added early Err for short/misaligned data.
fn pool_from_data_mut(data: &mut [u8]) -> Result<&mut StakePool, ProgramError> {
    if data.len() < STAKE_POOL_SIZE {
        return Err(StakeError::InvalidAccount.into());
    }
    bytemuck::try_from_bytes_mut::<StakePool>(&mut data[..STAKE_POOL_SIZE])
        .map_err(|_| ProgramError::InvalidAccountData)
}

fn pool_from_data(data: &[u8]) -> Result<&StakePool, ProgramError> {
    if data.len() < STAKE_POOL_SIZE {
        return Err(StakeError::InvalidAccount.into());
    }
    bytemuck::try_from_bytes::<StakePool>(&data[..STAKE_POOL_SIZE])
        .map_err(|_| ProgramError::InvalidAccountData)
}

fn deposit_from_data_mut(data: &mut [u8]) -> Result<&mut StakeDeposit, ProgramError> {
    if data.len() < STAKE_DEPOSIT_SIZE {
        return Err(StakeError::InvalidAccount.into());
    }
    bytemuck::try_from_bytes_mut::<StakeDeposit>(&mut data[..STAKE_DEPOSIT_SIZE])
        .map_err(|_| ProgramError::InvalidAccountData)
}

fn deposit_from_data(data: &[u8]) -> Result<&StakeDeposit, ProgramError> {
    if data.len() < STAKE_DEPOSIT_SIZE {
        return Err(StakeError::InvalidAccount.into());
    }
    bytemuck::try_from_bytes::<StakeDeposit>(&data[..STAKE_DEPOSIT_SIZE])
        .map_err(|_| ProgramError::InvalidAccountData)
}

pub fn process(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    let instruction = StakeInstruction::unpack(instruction_data)?;

    match instruction {
        StakeInstruction::InitPool {
            cooldown_slots,
            deposit_cap,
        } => process_init_pool(
            program_id,
            accounts,
            cooldown_slots,
            deposit_cap,
            V5Init::first_loss_defaults(),
        ),
        StakeInstruction::InitPoolV5 {
            cooldown_slots,
            deposit_cap,
            risk_mode,
            deploy_target_bps,
            liquid_buffer_bps,
            hysteresis_bps,
        } => process_init_pool(
            program_id,
            accounts,
            cooldown_slots,
            deposit_cap,
            V5Init {
                risk_mode,
                deploy_target_bps,
                liquid_buffer_bps,
                hysteresis_bps,
            },
        ),
        StakeInstruction::Deposit { amount } => process_deposit(program_id, accounts, amount, None),
        StakeInstruction::DepositWithConsent {
            amount,
            accept_first_loss_version,
            target_bps,
            buffer_bps,
            hysteresis_bps,
        } => process_deposit(
            program_id,
            accounts,
            amount,
            Some(DepositConsent {
                version: accept_first_loss_version,
                target_bps,
                buffer_bps,
                hysteresis_bps,
            }),
        ),
        StakeInstruction::SyncInsuranceDeployment => {
            process_sync_insurance_deployment(program_id, accounts)
        }
        StakeInstruction::ProposeDeployTarget { target_bps } => {
            process_propose_deploy_target(program_id, accounts, target_bps)
        }
        StakeInstruction::CommitDeployTarget => process_commit_deploy_target(program_id, accounts),
        StakeInstruction::Withdraw { lp_amount } => {
            process_withdraw(program_id, accounts, lp_amount)
        }
        // v5: the creator-admin flush is removed (I-S1).
        StakeInstruction::FlushToInsurance { .. } => Err(StakeError::DeprecatedV5.into()),
        StakeInstruction::UpdateConfig {
            new_cooldown_slots,
            new_deposit_cap,
        } => process_update_config(program_id, accounts, new_cooldown_slots, new_deposit_cap),
        StakeInstruction::ProposeAdmin { new_admin } => {
            process_propose_admin(program_id, accounts, new_admin)
        }
        StakeInstruction::AcceptAdmin => process_accept_admin(program_id, accounts),
        StakeInstruction::ProposeCooldownIncrease { new_cooldown_slots } => {
            process_propose_cooldown_increase(program_id, accounts, new_cooldown_slots)
        }
        StakeInstruction::CommitCooldownIncrease => {
            process_commit_cooldown_increase(program_id, accounts)
        }
        StakeInstruction::CancelCooldownIncrease => {
            process_cancel_cooldown_increase(program_id, accounts)
        }
        StakeInstruction::BindInsuranceAuthority => {
            process_bind_insurance_authority(program_id, accounts)
        }
        StakeInstruction::RotateInsuranceAuthority => {
            process_rotate_insurance_authority(program_id, accounts)
        }
        StakeInstruction::BurnAssetAdmin => process_burn_asset_admin(program_id, accounts),
        StakeInstruction::RotateInsuranceOperator => {
            process_rotate_insurance_operator(program_id, accounts)
        }
        StakeInstruction::ReturnInsurance { amount } => {
            process_return_insurance(program_id, accounts, amount)
        }
        // v5: recovery is part of SyncInsuranceDeployment.
        StakeInstruction::RecoverFlushedInsurance { .. } => Err(StakeError::DeprecatedV5.into()),
        StakeInstruction::RecoverTerminalInsurance { amount } => {
            process_recover_terminal_insurance(program_id, accounts, amount)
        }
        StakeInstruction::AdminCloseSlab => process_admin_close_slab(program_id, accounts),
        StakeInstruction::AccrueFees => process_accrue_fees(program_id, accounts),
        StakeInstruction::InitTradingPool {
            cooldown_slots,
            deposit_cap,
        } => process_init_trading_pool(program_id, accounts, cooldown_slots, deposit_cap),
        StakeInstruction::AdminSetHwmConfig {
            enabled,
            hwm_floor_bps,
        } => process_admin_set_hwm_config(program_id, accounts, enabled, hwm_floor_bps),
        StakeInstruction::AdminSetTrancheConfig {
            junior_fee_mult_bps,
        } => process_admin_set_tranche_config(program_id, accounts, junior_fee_mult_bps),
        StakeInstruction::DepositJunior { amount } => {
            process_deposit_junior(program_id, accounts, amount)
        }
        StakeInstruction::SetMarketResolved => process_set_market_resolved(program_id, accounts),
        StakeInstruction::AdminResolveMarket => process_admin_resolve_market(program_id, accounts),
        StakeInstruction::AdminUpdateFeeSplit {
            creator_share_bps,
            lp_share_bps,
            insurance_share_bps,
        } => process_admin_update_fee_split(
            program_id,
            accounts,
            creator_share_bps,
            lp_share_bps,
            insurance_share_bps,
        ),
        StakeInstruction::AdminUpdateMaintenanceFeePerSlot {
            maintenance_fee_per_slot,
        } => process_admin_update_maintenance_fee_per_slot(
            program_id,
            accounts,
            maintenance_fee_per_slot,
        ),
        StakeInstruction::AdminUpdateBackingFeePolicy {
            domain,
            fee_bps,
            insurance_share_bps,
        } => process_admin_update_backing_fee_policy(
            program_id,
            accounts,
            domain,
            fee_bps,
            insurance_share_bps,
        ),
        StakeInstruction::AdminUpdateTradeFeePolicy { trade_fee_base_bps } => {
            process_admin_update_trade_fee_policy(program_id, accounts, trade_fee_base_bps)
        }
    }
}

// ═══════════════════════════════════════════════════════════════
// 0: InitPool
// ═══════════════════════════════════════════════════════════════

/// v5 InitPool risk settings (Phase 4 item 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V5Init {
    pub risk_mode: u8,
    pub deploy_target_bps: u16,
    pub liquid_buffer_bps: u16,
    pub hysteresis_bps: u16,
}

impl V5Init {
    /// The 16-byte InitPool: FIRST_LOSS with the protocol defaults (founder decision 5).
    pub fn first_loss_defaults() -> Self {
        Self {
            risk_mode: state::RISK_MODE_FIRST_LOSS,
            deploy_target_bps: state::DEPLOY_TARGET_DEFAULT_BPS,
            liquid_buffer_bps: state::LIQUID_BUFFER_DEFAULT_BPS,
            hysteresis_bps: state::HYSTERESIS_DEFAULT_BPS,
        }
    }

    /// Protocol bounds: FIRST_LOSS target <= 8,000 bps and target + buffer <= 10,000;
    /// FEE_ONLY never deploys (target 0); hysteresis <= 2,000; legacy mode 0 is not
    /// creatable.
    pub fn validate(&self) -> ProgramResult {
        let ok = match self.risk_mode {
            state::RISK_MODE_FIRST_LOSS => {
                self.deploy_target_bps <= state::DEPLOY_TARGET_MAX_BPS
                    && (self.deploy_target_bps as u32) + (self.liquid_buffer_bps as u32) <= 10_000
            }
            state::RISK_MODE_FEE_ONLY => self.deploy_target_bps == 0,
            _ => false,
        } && self.hysteresis_bps <= state::HYSTERESIS_MAX_BPS
            && self.liquid_buffer_bps <= 10_000;
        if ok {
            Ok(())
        } else {
            Err(StakeError::InvalidDeployConfig.into())
        }
    }
}

fn process_init_pool(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    cooldown_slots: u64,
    deposit_cap: u64,
    v5: V5Init,
) -> ProgramResult {
    v5.validate()?;
    let accounts_iter = &mut accounts.iter();

    let admin = next_account_info(accounts_iter)?;
    let slab = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let lp_mint = next_account_info(accounts_iter)?;
    let vault = next_account_info(accounts_iter)?;
    let vault_auth = next_account_info(accounts_iter)?;
    let collateral_mint = next_account_info(accounts_iter)?;
    let percolator_program = next_account_info(accounts_iter)?;
    let token_program = next_account_info(accounts_iter)?;
    let system_program = next_account_info(accounts_iter)?;
    let rent_sysvar = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    // Validate percolator_program against known-good allowlist.
    // Without this, a malicious admin could set percolator_program to an
    // attacker-controlled program, then drain the vault via FlushToInsurance CPI.
    //
    // N-3: PERCOLATOR_DEVNET is removed from the mainnet allowlist. Both IDs were
    // accepted on any network; if the devnet deploy keypair is compromised an attacker
    // can deploy a malicious binary at the devnet address on mainnet, create a pool
    // pointing to it, and drain the vault via FlushToInsurance PDA-signer propagation.
    // The devnet program ID has no legitimate use on mainnet; gate it with the
    // "devnet" feature flag so it only compiles in when explicitly requested.
    {
        const PERCOLATOR_MAINNET: Pubkey =
            solana_program::pubkey!("ESa89R5Es3rJ5mnwGybVRG1GrNt9etP11Z5V2QWD4edv");
        // v18 coordinated fresh-ID redeploy (2026-09-22): the devnet wrapper moved to a
        // brand-new program address (GnwdeQr…) so no pre-existing v17 account survives under
        // it. This allowlist must trust that fresh id; the prior devnet wrapper (DhSkE7u…, v17)
        // is abandoned, not trusted. Mirrors percolator-nft cpi_v16.rs PERCOLATOR_DEVNET and the
        // wrapper's compiled-in devnet pin — all three move together.
        // v18.3 fresh-ID redeploy (2026-09-29): moved to ETDLAdi… (v2.1 2026-10-05: 5NGgnU2j…) so the damaged
        // GnwdeQr… markets are abandoned; GnwdeQr… is no longer trusted.
        #[cfg(feature = "devnet")]
        const PERCOLATOR_DEVNET: Pubkey =
            solana_program::pubkey!("6kpg2wi7vwkn7E9rvodXSktYRhna8TWjiZrC1dBek6NM");
        let is_valid = *percolator_program.key == PERCOLATOR_MAINNET;
        #[cfg(feature = "devnet")]
        let is_valid = is_valid || *percolator_program.key == PERCOLATOR_DEVNET;
        if !is_valid {
            msg!(
                "Error: invalid percolator program {}",
                percolator_program.key
            );
            return Err(StakeError::InvalidPercolatorProgram.into());
        }
    }

    // BUG-13: Validate cooldown_slots at InitPool time, consistent with UpdateConfig.
    // UpdateConfig already calls validate_cooldown_slots(), so allowing cooldown_slots=0
    // at init creates an inconsistency: a pool created with cooldown=0 could never be
    // updated to any non-zero value without a race window where it had no cooldown.
    validate_cooldown_slots(cooldown_slots)?;

    // Derive and verify pool PDA
    let (expected_pool, pool_bump) = state::derive_pool_pda(program_id, slab.key);
    if *pool_pda.key != expected_pool {
        return Err(StakeError::InvalidPda.into());
    }

    if !pool_pda.data_is_empty() {
        return Err(StakeError::AlreadyInitialized.into());
    }

    // Derive vault authority
    let (expected_vault_auth, vault_auth_bump) =
        state::derive_vault_authority(program_id, &expected_pool);
    if *vault_auth.key != expected_vault_auth {
        return Err(StakeError::InvalidPda.into());
    }

    // Prevent circular LP minting: if collateral_mint == lp_mint, a deposit would
    // accept LP tokens as collateral and mint more LP tokens in return, creating
    // an infinite-value inflation loop. E.g., attacker deposits 1 LP → mints 1 LP → repeat.
    if lp_mint.key == collateral_mint.key {
        msg!("Error: lp_mint and collateral_mint must differ — circular minting not allowed");
        return Err(StakeError::InvalidMint.into());
    }

    // Validate token program BEFORE any invoke_signed that grants PDA signer authority
    verify_token_program(token_program)?;

    // Issue #6 lineage reconciliation: ensure the slab is owned by the wrapper program
    // we are about to CPI into. `percolator_program` is already pinned to a hardcoded
    // mainnet/devnet allowlist above, so this additionally confirms `slab` is a real
    // market of THAT wrapper (not an arbitrary account) before we cross the CPI
    // boundary — mirrors percolator-vault@eb3ebe8 src/processor.rs's equivalent guard.
    if *slab.owner != *percolator_program.key {
        msg!("InitPool: slab is not owned by percolator_program");
        return Err(StakeError::InvalidPercolatorProgram.into());
    }

    // M-4 (AUD-S2-3, security review 2026-10-14): every pool this program creates is v5
    // (`V5Init::validate` admits FIRST_LOSS and FEE_ONLY only), and a v5 bind (tag 19) refuses a
    // multi-asset market with 48 forever. A third party can append an asset (wrapper tag 40)
    // only while `permissionless_market_init_fee != 0`; with fee 0 only `marketauth` can. The CPI
    // below hands `marketauth` to the pool PDA, and this program proxies neither wrapper tag 59
    // (the fee setter) nor tag 40, so after it both readings are frozen for the pool's life.
    // Refusing here, before the pool exists, therefore makes the griefable state unreachable,
    // and the creator (still `marketauth`) can repair the market (fee 0) and retry. Fail closed
    // on an unpinned layout. INVARIANT for future changes: adding a tag-59 or tag-40 proxy
    // re-opens M-4.
    {
        let (max_market_slots, permissionless_init_fee) =
            state::read_wrapper_asset_append_guard(&slab.try_borrow_data()?)
                .ok_or(StakeError::UnsupportedWrapperLayout)?;
        if max_market_slots != 1 || permissionless_init_fee != 0 {
            msg!(
                "InitPool: v5 pools need a single-asset market with permissionless init fee 0 (slots {}, fee {})",
                max_market_slots,
                permissionless_init_fee
            );
            return Err(StakeError::MultiAssetMarketNotSupported.into());
        }
    }

    // authfreeze-d5d3ee7 round 2: a freeze-aware wrapper births asset 0's insurance authority AND
    // operator = THIS pool's `vault_auth` and FROZEN (wrapper p4_flags bit 4) at InitMarket. A market
    // frozen to any other key can never be bound to this pool (the wrapper refuses every tag 65 kind 1/2
    // on asset 0), so a pool on it would be dead (stakers' deposits could never back the insurance):
    // refuse with `InsuranceAuthorityFrozen` (50) before the pool exists. Unfrozen (pre-freeze) markets
    // keep the old flow (Bind CPIs the two rotations).
    refuse_unless_frozen_to(slab, &expected_vault_auth, "InitPool")?;

    // InitPool now performs a wrapper UpdateAuthority (tag 32) CPI that rotates
    // marketauth to this pool PDA (see `cpi::cpi_update_authority` below), and that
    // CPI marks the slab/market writable. Require the outer InitPool account
    // metadata to provide the same writable privilege before crossing the CPI
    // boundary — a top-level non-writable slab would otherwise fail deep inside the
    // wrapper's `expect_writable(market_ai)` with a confusing error.
    if !slab.is_writable {
        msg!("InitPool: slab must be writable for marketauth admin-handoff CPI");
        return Err(ProgramError::InvalidArgument);
    }

    // Validate the rent sysvar account early (it is still passed to the LP-mint/vault
    // initialize CPIs below); create_or_adopt_pda reads rent via Rent::get() internally.
    let _ = Rent::from_account_info(rent_sysvar)?;

    // Create pool PDA account. Robust against pool-PDA squatting (a griefer pre-funding
    // this deterministic address would make a bare create_account abort and block InitPool
    // for this slab). See #163.
    let pool_seeds: &[&[u8]] = &[b"stake_pool", slab.key.as_ref(), &[pool_bump]];
    create_or_adopt_pda(
        pool_pda,
        admin,
        system_program,
        program_id,
        STAKE_POOL_SIZE,
        pool_seeds,
    )?;

    // Issue #6 lineage reconciliation: prove the initializer is the CURRENT wrapper
    // marketauth by transferring wrapper admin authority to this pool PDA during
    // initialization, atomically with pool creation. If `admin` is not the current
    // wrapper marketauth, the wrapper CPI fails closed and the whole InitPool tx
    // reverts (pool PDA creation above rolls back too — single-transaction atomicity).
    // This irreversibly moves the wrapper's overall marketauth from the human creator
    // to this pool PDA — ported byte-for-byte from the deployed percolator-vault's
    // InitPool CPI (percolator-vault@eb3ebe8 src/processor.rs:340) so a redeploy of
    // THIS program preserves the exact on-chain behavior the launch wizard's
    // authority-sequencing depends on. See `cpi::cpi_update_authority` doc comment.
    cpi::cpi_update_authority(percolator_program, admin, pool_pda, slab, pool_seeds)?;

    // Create LP mint (mint authority = vault_auth PDA, freeze authority = None).
    // FINDING-4: Passing Some(vault_auth.key) as freeze authority would allow the
    // admin (who controls vault_auth) to freeze any LP holder's token account,
    // permanently preventing withdrawals. Freeze authority must NOT be retained —
    // the holder must always be able to redeem.
    //
    // #167 (LP is a NON-TRANSFERABLE position receipt, by decision): withdrawal is
    // gated by a per-(pool,user) StakeDeposit record that does NOT move with the LP
    // token, so transferring/selling the LP strands the underlying collateral (the
    // new holder has no record to redeem against; the old record is empty). We do
    // not enforce non-transferability on-chain (no freeze authority — see above; no
    // Token-2022 transfer hook); leaving freeze=None is purely the FINDING-4
    // anti-freeze guarantee and is NOT an endorsement of transferring. Clients must
    // treat the LP as a soulbound receipt. (Enforced non-transferability via a
    // transfer hook is the future hardening; tracked in #167.)
    // Read collateral mint decimals before creating the LP mint.
    // The collateral_mint account is already in scope and its key is
    // verified above (circular-mint guard + stored in pool state).
    let collateral_decimals = {
        let mint_data = collateral_mint.try_borrow_data()?;
        if mint_data.len() < crate::spl_token::state::Mint::LEN {
            return Err(StakeError::InvalidAccount.into());
        }
        crate::spl_token::state::Mint::unpack(&mint_data)?.decimals
    };

    let vault_auth_seeds: &[&[u8]] = &[b"vault_auth", pool_pda.key.as_ref(), &[vault_auth_bump]];
    invoke_signed(
        &crate::spl_token::initialize_mint(
            token_program.key,
            lp_mint.key,
            vault_auth.key,
            None, // freeze_authority: None — LP tokens must not be freezable
            collateral_decimals,
        )?,
        &[lp_mint.clone(), rent_sysvar.clone()],
        &[vault_auth_seeds],
    )?;

    // Initialize vault token account (authority = vault_auth PDA)
    invoke_signed(
        &crate::spl_token::initialize_account(
            token_program.key,
            vault.key,
            collateral_mint.key,
            vault_auth.key,
        )?,
        &[
            vault.clone(),
            collateral_mint.clone(),
            vault_auth.clone(),
            rent_sysvar.clone(),
        ],
        &[vault_auth_seeds],
    )?;

    // Write pool state
    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    pool.is_initialized = 1;
    pool.bump = pool_bump;
    pool.vault_authority_bump = vault_auth_bump;
    pool.admin_transferred = 0; // deprecated field, always 0
    pool.slab = slab.key.to_bytes();
    pool.admin = admin.key.to_bytes();
    // FINDING-6 (SECURITY NOTE): collateral_mint is admin-provided and NOT verified
    // against slab on-chain data. We cannot read the slab's internal data layout from
    // this program without a hard dependency on percolator-prog. This is an admin-trust
    // assumption tracked in the threat model: the admin is responsible for passing the
    // correct collateral_mint that matches the slab's configured collateral token.
    pool.collateral_mint = collateral_mint.key.to_bytes();
    pool.lp_mint = lp_mint.key.to_bytes();
    pool.vault = vault.key.to_bytes();
    pool.total_deposited = 0;
    pool.total_lp_supply = 0;
    pool.cooldown_slots = cooldown_slots;
    pool.deposit_cap = deposit_cap;
    pool.total_flushed = 0;
    pool.total_returned = 0;
    pool.total_withdrawn = 0;
    pool.percolator_program = percolator_program.key.to_bytes();
    // PERC-272 + two-step admin: explicit zero (defense-in-depth). The PDA is
    // zero-filled at create_account so these are already 0, but explicit init
    // documents genesis state and guards against any future non-zeroed alloc.
    // In particular total_fees_earned MUST start at 0 so the first AccrueFees
    // pre-seed guard (total_lp_supply>0) cannot be bypassed by a stale field.
    pool.total_fees_earned = 0;
    pool.last_fee_accrual_slot = 0;
    pool.mode0_fees_attributed = 0;
    pool._reserved[61] = 0; // R-1 floor flags: no floor locked yet (explicit, as above)
    pool.pool_mode = 0; // InitTradingPool overrides to 1 after this call
    pool.pending_admin = [0u8; 32];
    pool.set_discriminator();
    // v5 (Phase 4 item 6).
    pool.risk_mode = v5.risk_mode;
    pool.consent_version = if v5.risk_mode == state::RISK_MODE_FIRST_LOSS {
        state::CONSENT_VERSION_FIRST_LOSS
    } else {
        0
    };
    pool.deploy_target_bps = v5.deploy_target_bps;
    pool.liquid_buffer_bps = v5.liquid_buffer_bps;
    pool.hysteresis_bps = v5.hysteresis_bps;
    pool.last_sync_slot = 0;
    pool.pending_target_bps = 0;
    pool.pending_target_slot = 0;
    pool.sync_cooldown_slots = state::SYNC_COOLDOWN_DEFAULT_SLOTS;
    pool.creator_forwarded_atoms = 0;

    msg!(
        "StakePool initialized for slab {} (admin transfer pending)",
        slab.key
    );
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 1: Deposit
// ═══════════════════════════════════════════════════════════════

/// v5 (S-5): what a first-loss depositor signs over: the risk-text version AND the pool's
/// deployment parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DepositConsent {
    version: u8,
    target_bps: u16,
    buffer_bps: u16,
    hysteresis_bps: u16,
}

/// S-5: the deployment target a depositor must accept: the committed target, or a PENDING raise
/// if larger (it can take effect while the deposit is held).
fn consent_target_bps(pool: &StakePool) -> u64 {
    let committed = pool.deploy_target_bps as u64;
    if pool.pending_target_slot != 0 {
        committed.max(pool.pending_target_bps)
    } else {
        committed
    }
}

fn process_deposit(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    amount: u64,
    consent: Option<DepositConsent>,
) -> ProgramResult {
    if amount == 0 {
        return Err(StakeError::ZeroAmount.into());
    }

    let accounts_iter = &mut accounts.iter();

    let user = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let user_ata = next_account_info(accounts_iter)?;
    let vault = next_account_info(accounts_iter)?;
    let lp_mint = next_account_info(accounts_iter)?;
    let user_lp_ata = next_account_info(accounts_iter)?;
    let vault_auth = next_account_info(accounts_iter)?;
    let deposit_pda = next_account_info(accounts_iter)?;
    let token_program = next_account_info(accounts_iter)?;
    let clock_sysvar = next_account_info(accounts_iter)?;
    let system_program = next_account_info(accounts_iter)?;
    // #290: wrapper market account (pool.slab). Required for a mode-0 pool; see pre_accrue_fee_modes.
    let fee_slab = accounts_iter.next();
    // v5 FIRST_LOSS: [12] the wrapper's InsuranceUnitsV20, [13] the wrapper program.
    let v5_units_ai = accounts_iter.next();
    let v5_wrapper_ai = accounts_iter.next();

    if !user.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    // I4: Validate pool account exists and is owned by stake program
    validate_account_not_empty(pool_pda)?;
    validate_account_owner(pool_pda, program_id)?;
    validate_account_writable(pool_pda)?;

    // Read and validate pool state
    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    validate_pool_version(pool)?;
    if pool.lp_mint != lp_mint.key.to_bytes() {
        return Err(StakeError::InvalidMint.into());
    }
    if pool.vault != vault.key.to_bytes() {
        return Err(StakeError::InvalidPda.into());
    }

    // v5 (I-S2): every FIRST_LOSS deposit carries the staker's signed consent to the
    // current risk text. S-5 (security review 2026-10-05): bound to the deployment parameters
    // too (target incl. a pending raise, buffer, hysteresis), so a staker never consents to
    // parameters other than the ones the pool enforces.
    let first_loss = pool.is_first_loss();
    if first_loss {
        let ok = match consent {
            Some(c) => {
                c.version == pool.consent_version
                    && c.target_bps as u64 == consent_target_bps(pool)
                    && c.buffer_bps == pool.liquid_buffer_bps
                    && c.hysteresis_bps == pool.hysteresis_bps
            }
            None => false,
        };
        if !ok {
            msg!(
                "Deposit: first-loss pool requires consent (version {}, target {}, buffer {}, hysteresis {}) (got {:?})",
                pool.consent_version,
                consent_target_bps(pool),
                pool.liquid_buffer_bps,
                pool.hysteresis_bps,
                consent
            );
            return Err(StakeError::ConsentRequired.into());
        }
    }

    // I7: Block deposits after market resolution
    if pool.market_resolved() {
        return Err(StakeError::MarketResolved.into());
    }
    // F-9: ...and after the WRAPPER resolved, which a permissionless stale resolve
    // does without ever setting the local flag.
    reject_deposit_into_terminal_market(pool, fee_slab)?;

    // I5: Validate vault_auth PDA derivation
    let (expected_vault_auth, _) = derive_vault_authority(program_id, pool_pda.key);
    if *vault_auth.key != expected_vault_auth {
        return Err(StakeError::InvalidAccount.into());
    }

    // Check deposit cap against CURRENT pool value, not lifetime deposits.
    // Using total_deposited (monotonically increasing) would permanently lock
    // the pool once lifetime deposits hit the cap, even if 99% was withdrawn.
    // (H6 fix)
    if pool.deposit_cap > 0 {
        // #154: enforce the cap on PRINCIPAL TVL (no accrued fees), not total_pool_value();
        // otherwise fee appreciation on a mode-1 trading pool silently locks out new deposits.
        // v5: a first-loss pool's deployed principal is still staker principal.
        let current_value = if first_loss {
            pool.total_deposited.saturating_sub(pool.total_withdrawn)
        } else {
            pool.principal_tvl().ok_or(StakeError::Overflow)?
        };
        let new_value = current_value
            .checked_add(amount)
            .ok_or(StakeError::Overflow)?;
        if new_value > pool.deposit_cap {
            return Err(StakeError::DepositCapExceeded.into());
        }
    }

    // Validate token program BEFORE any invoke_signed that grants PDA signer authority.
    // Without this, attacker passes fake program → receives vault_auth signer → drains vault.
    verify_token_program(token_program)?;

    // Verify user_ata is owned by user (not just delegated) and holds the correct mint.
    // SPL token account layout: bytes [0..32] = mint, bytes [32..64] = owner.
    {
        // #195: the account must be SPL-Token-program-owned before we read its raw
        // layout — otherwise a non-token account with crafted bytes could satisfy the
        // mint/owner field checks below (the SPL CPI would later revert, but fail fast).
        if *user_ata.owner != crate::spl_token::id() {
            msg!("Error: user_ata is not owned by the SPL Token program");
            return Err(StakeError::InvalidAccount.into());
        }
        let ata_data = user_ata.try_borrow_data()?;
        if ata_data.len() < crate::spl_token::state::ACCOUNT_LEN {
            return Err(StakeError::InvalidAccount.into());
        }
        // Mint check: reject ATAs for wrong token (defense-in-depth; SPL would also catch
        // this on transfer, but an explicit check here gives a clear error and prevents
        // amount/balance reads from being made against the wrong token type).
        let mint_bytes: &[u8; 32] = ata_data[0..32]
            .try_into()
            .map_err(|_| StakeError::InvalidAccount)?;
        if mint_bytes != &pool.collateral_mint {
            msg!("Error: user_ata mint does not match pool collateral_mint");
            return Err(StakeError::InvalidMint.into());
        }
        let owner_bytes: &[u8; 32] = ata_data[32..64]
            .try_into()
            .map_err(|_| StakeError::InvalidAccount)?;
        if owner_bytes != user.key.as_ref() {
            msg!("Error: user_ata is not owned by the signer — delegation attack blocked");
            return Err(StakeError::Unauthorized.into());
        }
    }

    // #211: the LP mint destination (user_lp_ata) must be owned by the depositor
    // source. Otherwise LP receipts can land in a token account the depositor
    // does not control while the deposit record stays keyed to the depositor.
    validate_lp_recipient_account(user_lp_ata, &pool.lp_mint, user.key)?;

    // #136: crystallize pending trading-fee surplus into share price BEFORE pricing this
    // deposit (modes 0 and 1 as of the 2026-07-19 fee-collection design's THIRD EDIT), so
    // LP cannot be minted at the stale pre-accrual price and capture fees earned before the
    // depositor joined. Reads the vault balance before the user->vault transfer below;
    // pool.vault == vault.key was verified above.
    //
    // (Rebase note #160: KEEP main's pre_accrue_fee_modes (PR #148 refactor, renamed
    // 2026-07-19) — #160's branch predated it and carried the old inline accrue block,
    // which is dropped here. The senior recovery-snipe gate below is added AFTER it.)
    pre_accrue_fee_modes(pool, vault, fee_slab, true)?;

    // Insurance recovery-snipe gate (SENIOR path) — completes #150 for the senior tranche
    // (see #159). When tranches are on and a flushed loss has spilled PAST junior into
    // senior, the senior sub-pool is marked down (distribute_loss: senior_loss > 0 IFF
    // net_loss > junior_balance), so senior_balance() is depressed. A late senior depositor
    // could mint cheap LP here and redeem at the restored price after ReturnInsurance,
    // stealing the recovery from the incumbent seniors who actually bore the loss. Pause
    // exactly that window. The condition is PRECISE — not the junior gate's bare
    // flushed > returned — because senior_balance() is a pure function of current state, so
    // senior is depressed IFF net_loss > junior_balance(now). A junior-ABSORBED loss
    // (net_loss <= junior_balance) leaves senior_balance() unchanged and offers nothing to
    // snipe, so senior deposits stay open; gating it instead would DoS senior deposits for
    // the entire (possibly never-returned) life of a loss junior fully covers. Self-lifts as
    // ReturnInsurance raises total_returned. Tranche-only: the non-tranche/global path (#139)
    // is untouched. The senior WITHDRAW path is intentionally not changed here (separate
    // finding). junior_balance() is the raw stored balance — the same value distribute_loss
    // measures absorption against.
    //
    // #162 (permanent-loss freeze, BY DESIGN): if a loss is never returned (genuinely
    // realized — the market consumed the topped-up insurance), net_loss stays positive and
    // this gate never lifts, so senior deposits stay frozen. This is a deliberate, safe
    // consequence — the pool is fully backed and existing LPs withdraw at the marked-down
    // price; only NEW deposits are blocked. We do NOT auto-write-off after a clock/resolution:
    // (a) admin keys are burned so an admin write-off op is uncallable, (b) resolved markets
    // already block all deposits (see market_resolved gate above), so a resolution-keyed lift
    // is moot, and (c) a bare time-box would unfairly realize a still-recoverable loss and kill
    // the incumbents' legitimate recovery. The perfectly-fair admin-free fix is permissionless
    // reconciliation against the bound market's real insurance balance (deferred — tight
    // coupling, needs LiteSVM verification vs a live market). v17 ships Accept-&-document.
    if pool.tranche_enabled() {
        // A-H3: gate on how much a recovery could ADD to `senior_balance()`, not on
        // whether senior is currently depressed.
        //
        // #159 gated on `net_loss > junior_balance()`. That measured the right thing
        // only while `total_returned` moved solely with wrapper tokens. `ReturnInsurance`
        // (tag 10) credits it from the admin's own wallet, so `net_loss` can read 0 while
        // `wrapper_recoverable()` is still the whole flush and the permissionless tag 23
        // is still armed — and because `effective_junior_balance()` saturates at raw
        // `junior_balance()` once `net_loss` is 0, that recovery lands entirely on senior.
        //
        // Reusing the non-tranche arm's `wrapper_recoverable() > 0` would over-block: on a
        // junior-absorbed loss a recovery raises `effective_junior_balance()` by what it
        // raises `total_pool_value()`, leaving `senior_balance()` invariant and nothing to
        // snipe. `senior_recovery_exposure()` (state.rs) is zero in exactly that region.
        //
        // Strict superset of #159: `wrapper_recoverable() >= net_loss` always, so
        // `net_loss > junior_balance()` implies `exposure > 0`. Replacing the predicate
        // can only add blocking.
        //
        // #162 is unchanged in kind — same permissionless lift, same reopen condition as
        // the H-1 resolve gate.
        let exposure = pool.senior_recovery_exposure();
        if exposure > 0 {
            msg!(
                "DepositSenior paused: a recovery could raise senior_balance() by {} (recoverable {}, net_loss {}, junior_balance {}) — call RecoverFlushedInsurance first",
                exposure,
                pool.wrapper_recoverable(),
                pool.total_flushed.saturating_sub(pool.total_returned),
                pool.junior_balance(),
            );
            return Err(StakeError::InsuranceLossOutstanding.into());
        }
    } else if !first_loss && pool.wrapper_recoverable() > 0 {
        // (v5: a FIRST_LOSS pool prices its deployed insurance at the wrapper's ENTRY reading
        // below, so no permissionless recovery can reprice it: there is no window to snipe.)
        // A-H2: refuse to mint while a permissionless recovery could reprice the pool.
        //
        // `RecoverFlushedInsurance` (tag 23) is permissionless, so any caller can move
        // `wrapper_recoverable()` into `total_pool_value()` at a time of their choosing.
        // A depositor who mints first buys at the flush-marked-down price and captures
        // the restoration pro-rata from the incumbents who bore the markdown.
        //
        // Gating tag 23 would not close this: the attacker only has to hold LP across any
        // restoring event, and an unrelated caller's recover — or the admin's own
        // `ReturnInsurance` — pays identically. Hence a mint-side gate.
        //
        // The quantity is `wrapper_recoverable()`, not `total_flushed - total_returned`:
        // `ReturnInsurance` credits `total_returned` from the admin's own wallet without
        // moving wrapper tokens, so that expression can read 0 while the whole flush is
        // still injectable. `wrapper_recoverable()` is the cap tag 23 enforces on itself,
        // i.e. the largest price move an unprivileged caller can cause.
        //
        // Not the #162 freeze: the blocked party lifts it themselves by prepending tag 23
        // to the same transaction, and deposits reopen on `wrapper_fully_recovered()` —
        // the condition that already gates H-1 resolution. It stays shut only when the
        // flush genuinely cannot be pulled back, where minting would misprice in one
        // direction or the other regardless.
        msg!(
            "Deposit paused: {} of flushed insurance is still recoverable — call RecoverFlushedInsurance first",
            pool.wrapper_recoverable(),
        );
        return Err(StakeError::InsuranceLossOutstanding.into());
    }

    // Calculate LP tokens to mint.
    //
    // When tranches are enabled this is the SENIOR deposit path (junior deposits
    // go through process_deposit_junior). It MUST price against the senior
    // sub-pool (senior_balance / senior_total_lp) — the same basis the senior
    // WITHDRAW path values against (see calc_senior_collateral_for_withdraw) and
    // mirroring process_deposit_junior. Pricing senior deposits at the GLOBAL
    // ratio while redeeming at the senior ratio let an unprivileged user mint
    // cheap and redeem dear after a junior-absorbed loss, extracting value from
    // existing senior LPs.
    //
    // First-senior bootstrap and the orphaned-value (C9) guard are handled INSIDE
    // calc_senior_lp_for_deposit (it delegates to calc_lp_for_deposit) — NOT
    // special-cased here. A *true* first senior deposit has senior_balance == 0
    // (an empty pool, or a junior-first pool where junior captures 100% of fees,
    // so senior_balance stays 0), which mints 1:1. The ONLY state with
    // senior_total_lp == 0 while senior_balance > 0 is ORPHANED senior value (all
    // senior LP exited, then insurance was returned post-resolution): there the
    // C9 guard returns None and we REJECT, exactly as the non-tranche path does.
    // Seeding 1:1 against an orphan (an earlier version of this branch did) is a
    // C9 bypass — a 1-token deposit would mint 1 LP against the orphan and redeem
    // the whole orphaned balance. So senior_total_lp == 0 is NOT bootstrapped 1:1
    // unconditionally; it defers to the same guard the global path uses.
    let lp_to_mint = if pool.tranche_enabled() {
        // D8: a tranche pool cannot apportion pending close-out growth between its sub-pools.
        if pending_closeout_growth_for_deposit(pool, vault, fee_slab, None)? != 0 {
            return Err(StakeError::PendingCloseoutGrowth.into());
        }
        let senior_lp = pool.senior_total_lp();
        let senior_bal = pool.senior_balance().ok_or(StakeError::Overflow)?;
        crate::math::calc_senior_lp_for_deposit(senior_lp, senior_bal, amount)
            .ok_or(StakeError::Overflow)?
    } else if first_loss {
        // v5: pool value = liquid + deployed units at the wrapper's ENTRY (mint) reading (the
        // higher one), so a newcomer never buys below the incumbents' value.
        let units = v5_read_units(
            pool,
            user,
            fee_slab.ok_or(ProgramError::NotEnoughAccountKeys)?,
            v5_units_ai.ok_or(ProgramError::NotEnoughAccountKeys)?,
            v5_wrapper_ai.ok_or(ProgramError::NotEnoughAccountKeys)?,
            system_program,
        )?;
        // W-5 / S-3 (security review 2026-10-05): with stake units deployed, a deposit priced at
        // the ENTRY reading while the EXIT reading is lower (G9 receivable / reservation open)
        // taxes the newcomer for the incumbents' benefit; wait until the readings agree.
        if units.units_stake != 0 && units.snap_mint != units.snap_free {
            msg!(
                "Deposit: insurance readings diverged (mint {} != free {})",
                units.snap_mint,
                units.snap_free
            );
            return Err(StakeError::InsuranceReadingsDiverged.into());
        }
        let deployed =
            crate::math::deployed_value(units.units_stake, units.units_total, units.snap_mint)
                .ok_or(StakeError::Overflow)?;
        let pv = crate::math::pool_value_v5(
            pool.total_pool_value().ok_or(StakeError::Overflow)?,
            deployed,
        )
        .ok_or(StakeError::Overflow)?;
        // D8 (mark-to-close): price in the creator-class growth the close-out will book.
        let growth = pending_closeout_growth_for_deposit(pool, vault, fee_slab, Some(&units))?;
        let pv = pv.checked_add(growth).ok_or(StakeError::Overflow)?;
        crate::math::calc_lp_for_deposit(pool.total_lp_supply, pv, amount)
            .ok_or(StakeError::Overflow)?
    } else {
        // D8 (mark-to-close): price in the close-out growth (FEE_ONLY: read from the market).
        let growth = pending_closeout_growth_for_deposit(pool, vault, fee_slab, None)?;
        let pv = pool
            .total_pool_value()
            .ok_or(StakeError::Overflow)?
            .checked_add(growth)
            .ok_or(StakeError::Overflow)?;
        crate::math::calc_lp_for_deposit(pool.total_lp_supply, pv, amount)
            .ok_or(StakeError::Overflow)?
    };
    // S-4: reject a zero-share mint EXPLICITLY (dedicated variant, not the generic
    // ZeroAmount). A nonzero deposit that rounds to 0 LP at the current share price
    // must never transfer collateral in while minting nothing. Share price derives
    // from tracked counters (total_pool_value), never the raw vault balance, so a
    // direct token donation cannot inflate it — see math::calc_lp_for_deposit.
    if lp_to_mint == 0 {
        return Err(StakeError::ZeroSharesMinted.into());
    }

    // N7: capture total_lp_supply BEFORE this deposit's own increment, so
    // apply_minimum_liquidity_lock can tell whether this is the pool's true
    // genesis deposit. `lp_to_mint` (full, pre-lock) is what pool.total_lp_supply
    // is incremented by below; `mint_amount` (post-lock) is what actually gets
    // SPL-minted to the depositor.
    //
    // NEW-1 mirror (2026-10-09): on a tranche pool this is a SENIOR deposit into the
    // senior sub-pool (priced on senior_balance / senior_total_lp), so the floor is keyed
    // on the senior supply. If the pool's genesis was a junior deposit (whose floor sits
    // in junior_total_lp), the first senior deposit locks the senior sub-pool's own floor
    // here instead of starting it at 1:1 with no dead shares. Without tranches
    // senior_total_lp() == total_lp_supply, so nothing changes for those pools.
    let supply_before = if pool.tranche_enabled() {
        pool.senior_total_lp()
    } else {
        pool.total_lp_supply
    };
    let mint_amount = apply_minimum_liquidity_lock(supply_before, lp_to_mint)?;
    if supply_before == 0 {
        pool.record_floor_lock(false); // R-1: senior (or non-tranche genesis) floor
    }

    // Transfer collateral: user ATA → stake vault
    invoke(
        &crate::spl_token::transfer(
            token_program.key,
            user_ata.key,
            vault.key,
            user.key,
            &[],
            amount,
        )?,
        &[
            user_ata.clone(),
            vault.clone(),
            user.clone(),
            token_program.clone(),
        ],
    )?;

    // Mint LP tokens to user. N7: mints `mint_amount` (== lp_to_mint minus the
    // MINIMUM_LIQUIDITY dead-share floor on the genesis deposit only), not the
    // full `lp_to_mint` — see apply_minimum_liquidity_lock.
    let (_, vault_auth_bump) = state::derive_vault_authority(program_id, pool_pda.key);
    let vault_auth_seeds: &[&[u8]] = &[b"vault_auth", pool_pda.key.as_ref(), &[vault_auth_bump]];

    invoke_signed(
        &crate::spl_token::mint_to(
            token_program.key,
            lp_mint.key,
            user_lp_ata.key,
            vault_auth.key,
            &[],
            mint_amount,
        )?,
        &[
            lp_mint.clone(),
            user_lp_ata.clone(),
            vault_auth.clone(),
            token_program.clone(),
        ],
        &[vault_auth_seeds],
    )?;

    // Update pool totals. total_lp_supply tracks the FULL lp_to_mint (including
    // any MINIMUM_LIQUIDITY dead-share amount that was never actually minted to
    // any account above) — the permanent gap between this counter and real SPL
    // circulating supply IS the dead-share lock (see state::MINIMUM_LIQUIDITY doc).
    pool.total_deposited = pool
        .total_deposited
        .checked_add(amount)
        .ok_or(StakeError::Overflow)?;
    pool.total_lp_supply = pool
        .total_lp_supply
        .checked_add(lp_to_mint)
        .ok_or(StakeError::Overflow)?;

    // PERC-313: Refresh high-water mark after deposit (TVL increased)
    let clock = Clock::from_account_info(clock_sysvar)?;
    if pool.hwm_enabled() {
        let current_tvl = pool.total_pool_value().ok_or(StakeError::Overflow)?;
        pool.refresh_hwm(clock.epoch, current_tvl);
    }

    // Create or update per-user deposit PDA (cooldown tracking)
    let (expected_deposit_pda, deposit_bump) =
        state::derive_deposit_pda(program_id, pool_pda.key, user.key);
    if *deposit_pda.key != expected_deposit_pda {
        return Err(StakeError::InvalidPda.into());
    }

    // I4: Verify deposit PDA ownership for existing accounts
    if !deposit_pda.data_is_empty() && *deposit_pda.owner != *program_id {
        return Err(StakeError::InvalidAccount.into());
    }

    if deposit_pda.data_is_empty() {
        let deposit_seeds: &[&[u8]] = &[
            b"stake_deposit",
            pool_pda.key.as_ref(),
            user.key.as_ref(),
            &[deposit_bump],
        ];
        // Robust against deposit-PDA squatting: a griefer who pre-funds this
        // deterministic address with lamports would make a bare create_account abort
        // (AccountAlreadyInUse) and permanently brick the user's first deposit. See #163.
        create_or_adopt_pda(
            deposit_pda,
            user,
            system_program,
            program_id,
            STAKE_DEPOSIT_SIZE,
            deposit_seeds,
        )?;
    }

    let mut deposit_data = deposit_pda.try_borrow_mut_data()?;
    let deposit = deposit_from_data_mut(&mut deposit_data[..])?;

    if deposit.is_initialized != 1 {
        deposit.set_discriminator();
    } else if !deposit.validate_discriminator() {
        // #194: an already-initialized record must carry the correct StakeDeposit
        // discriminator; reject a forged account that set is_initialized without init.
        return Err(StakeError::InvalidAccount.into());
    }

    // PERC-303: Prevent mixing senior and junior LP in the same deposit PDA.
    // If this deposit is flagged as junior, reject senior deposits regardless
    // of current LP balance. Without the lp_amount > 0 check bypass, an attacker
    // could: deposit junior → withdraw all → deposit senior into same PDA →
    // withdraw using junior rates (reserved[8] still set).
    if deposit.is_junior_deposit() {
        return Err(StakeError::WrongTranche.into());
    }

    deposit.is_initialized = 1;
    deposit.bump = deposit_bump;
    deposit.pool = pool_pda.key.to_bytes();
    deposit.user = user.key.to_bytes();
    // BUG-8 (design note): Any deposit by a user resets last_deposit_slot for their ENTIRE
    // position, restarting the cooldown clock for all LP tokens they hold — not just the
    // newly minted ones.  This is intentional: it prevents users from avoiding cooldown by
    // making tiny "top-up" deposits while their main stake sits uncooled.  The trade-off is
    // that adding to an existing position extends the withdrawal wait for the whole balance.
    deposit.last_deposit_slot = clock.slot;
    deposit.lp_amount = deposit
        .lp_amount
        .checked_add(lp_to_mint)
        .ok_or(StakeError::Overflow)?;
    // D8 / #318 maturity gate: remember the young (recent) part of this record.
    deposit
        .record_young_mint(clock.slot, lp_to_mint, amount)
        .ok_or(StakeError::Overflow)?;

    msg!(
        "Deposited {} collateral, minted {} LP tokens",
        amount,
        lp_to_mint
    );
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 2: Withdraw
// ═══════════════════════════════════════════════════════════════

fn process_withdraw(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    lp_amount: u64,
) -> ProgramResult {
    if lp_amount == 0 {
        return Err(StakeError::ZeroAmount.into());
    }

    let accounts_iter = &mut accounts.iter();

    let user = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let user_lp_ata = next_account_info(accounts_iter)?;
    let lp_mint = next_account_info(accounts_iter)?;
    let vault = next_account_info(accounts_iter)?;
    let user_ata = next_account_info(accounts_iter)?;
    let vault_auth = next_account_info(accounts_iter)?;
    let deposit_pda = next_account_info(accounts_iter)?;
    let token_program = next_account_info(accounts_iter)?;
    let clock_sysvar = next_account_info(accounts_iter)?;
    // #290: wrapper market account (pool.slab). When present, pending wrapper-paid fees are
    // accrued before pricing (see pre_accrue_fee_modes). A mode-0 Withdraw without it is
    // refused (book_terminal_surplus_before_pricing, GH#315).
    let fee_slab = accounts_iter.next();
    // v5 FIRST_LOSS: [11] the wrapper's InsuranceUnitsV20, [12] the wrapper program, [13] system.
    let v5_units_ai = accounts_iter.next();
    let v5_wrapper_ai = accounts_iter.next();
    let v5_system_ai = accounts_iter.next();

    if !user.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    // BUG-1: Validate pool account exists, is owned by the stake program, and is writable
    // (matching the same guards in process_deposit lines 389-391).
    validate_account_not_empty(pool_pda)?;
    validate_account_owner(pool_pda, program_id)?;
    validate_account_writable(pool_pda)?;

    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    // BUG-2: Validate pool version, matching process_deposit line 403.
    validate_pool_version(pool)?;
    if pool.lp_mint != lp_mint.key.to_bytes() {
        return Err(StakeError::InvalidMint.into());
    }
    if pool.vault != vault.key.to_bytes() {
        return Err(StakeError::InvalidPda.into());
    }

    // Validate token program BEFORE any invoke_signed that grants PDA signer authority.
    verify_token_program(token_program)?;

    // Verify user_lp_ata is owned by the signer (not merely delegated) and holds the LP mint.
    // SPL token account layout: bytes [0..32] = mint, bytes [32..64] = owner.
    {
        let lp_ata_data = user_lp_ata.try_borrow_data()?;
        if lp_ata_data.len() < crate::spl_token::state::ACCOUNT_LEN {
            return Err(StakeError::InvalidAccount.into());
        }
        // Mint check: reject LP ATAs for a different mint (defense-in-depth).
        let mint_bytes: &[u8; 32] = lp_ata_data[0..32]
            .try_into()
            .map_err(|_| StakeError::InvalidAccount)?;
        if mint_bytes != &pool.lp_mint {
            msg!("Error: user_lp_ata mint does not match pool lp_mint");
            return Err(StakeError::InvalidMint.into());
        }
        // Delegation attack: if an attacker holds an Approve on a victim's LP ATA, they could
        // pass the victim's LP ATA as user_lp_ata, burn the victim's LP tokens, and receive
        // collateral from their OWN deposit record — effectively extracting double value while
        // the victim's LP is destroyed.
        let owner_bytes: &[u8; 32] = lp_ata_data[32..64]
            .try_into()
            .map_err(|_| StakeError::InvalidAccount)?;
        if owner_bytes != user.key.as_ref() {
            msg!("Error: user_lp_ata is not owned by the signer — delegation attack blocked");
            return Err(StakeError::Unauthorized.into());
        }
    }

    // Validate user_ata (collateral destination) is not the vault itself and
    // holds the correct mint.  Without the vault check, an attacker can pass
    // vault.key as user_ata — the SPL Transfer becomes a no-op self-transfer,
    // but LP is still burned and total_withdrawn still increments, desyncing
    // pool accounting from the actual vault balance.
    // NOTE: owner check is deliberately omitted — on withdrawal the user burns
    // their own LP and should be free to direct collateral to any address
    // (cold wallet, multisig, etc.).  This differs from process_deposit where
    // the owner check prevents draining a delegated victim's ATA.
    if user_ata.key == vault.key {
        msg!("Error: user_ata cannot be the pool vault — self-transfer blocked");
        return Err(StakeError::InvalidAccount.into());
    }
    {
        // #195: the account must be SPL-Token-program-owned before we read its raw
        // layout — otherwise a non-token account with crafted bytes could satisfy the
        // mint/owner field checks below (the SPL CPI would later revert, but fail fast).
        if *user_ata.owner != crate::spl_token::id() {
            msg!("Error: user_ata is not owned by the SPL Token program");
            return Err(StakeError::InvalidAccount.into());
        }
        let ata_data = user_ata.try_borrow_data()?;
        if ata_data.len() < crate::spl_token::state::ACCOUNT_LEN {
            return Err(StakeError::InvalidAccount.into());
        }
        let mint_bytes: &[u8; 32] = ata_data[0..32]
            .try_into()
            .map_err(|_| StakeError::InvalidAccount)?;
        if mint_bytes != &pool.collateral_mint {
            msg!("Error: user_ata mint does not match pool collateral_mint");
            return Err(StakeError::InvalidMint.into());
        }
    }

    // I5: Validate vault_auth PDA derivation
    let (expected_vault_auth, _) = derive_vault_authority(program_id, pool_pda.key);
    if *vault_auth.key != expected_vault_auth {
        return Err(StakeError::InvalidAccount.into());
    }

    // Validate deposit PDA derivation and ownership (defense-in-depth)
    let (expected_deposit_pda, _deposit_bump) =
        state::derive_deposit_pda(program_id, pool_pda.key, user.key);
    if *deposit_pda.key != expected_deposit_pda {
        return Err(StakeError::InvalidPda.into());
    }
    if *deposit_pda.owner != *program_id {
        return Err(StakeError::InvalidAccount.into());
    }
    if deposit_pda.data_len() < STAKE_DEPOSIT_SIZE {
        return Err(StakeError::InvalidAccount.into());
    }
    // N-10: deposit_pda is mutated later (lp_amount update); verify writability here
    // to match pool_pda (checked at line ~817) and give a clear StakeError rather than
    // an opaque runtime WritableAccountIsReadonly on a client-side bug.
    validate_account_writable(deposit_pda)?;

    // Check cooldown + read tranche flag in same borrow
    let clock = Clock::from_account_info(clock_sysvar)?;
    let is_junior;
    {
        let deposit_data_ref = deposit_pda.try_borrow_data()?;
        let deposit = deposit_from_data(&deposit_data_ref[..])?;

        // #194: validate the StakeDeposit discriminator before trusting the record.
        if !deposit.validate_discriminator() {
            return Err(StakeError::InvalidAccount.into());
        }
        if deposit.is_initialized != 1
            || deposit.user != user.key.to_bytes()
            || deposit.pool != pool_pda.key.to_bytes()
        {
            return Err(StakeError::Unauthorized.into());
        }
        // GH#268: the cooldown is EXCLUSIVE at its boundary. A withdrawal needs
        // `clock.slot > last_deposit_slot + cooldown_slots` (the documented rule,
        // tests/integration.rs::test_cooldown_boundary_is_exclusive); `<` let the exact
        // boundary slot through, one slot early.
        if clock.slot
            <= deposit
                .last_deposit_slot
                .saturating_add(pool.cooldown_slots)
        {
            return Err(StakeError::CooldownNotElapsed.into());
        }
        if lp_amount > deposit.lp_amount {
            return Err(StakeError::InsufficientLpTokens.into());
        }
        // Read tranche flag while we have the borrow
        is_junior = deposit.is_junior_deposit();
    }

    // #136: crystallize pending trading-fee surplus into share price BEFORE pricing this
    // withdrawal (modes 0 and 1 as of the 2026-07-19 fee-collection design's THIRD EDIT), so
    // the withdrawer realizes their fair share of earned fees (and the HWM floor sees true
    // TVL) rather than redeeming at the stale pre-accrual price. Reads the vault balance
    // before the vault->user transfer below; pool.vault verified above.
    // GH#309: once the bound market is a CloseSlab tombstone there is no live market to
    // read wrapper fee payouts from, and no further fees can ever accrue. Take the same
    // "no slab" path a pool that passes none already takes, instead of failing the
    // withdrawal outright and trapping the staker's funds in the vault.
    let post_close = slab_is_closed_tombstone(pool, fee_slab)?;
    let accrual_slab = if post_close { None } else { fee_slab };
    pre_accrue_fee_modes(pool, vault, accrual_slab, false)?;

    // v5 FIRST_LOSS (no tranches: refused on FIRST_LOSS): refresh and read the wrapper's unit
    // ledger once, BEFORE the terminal booking below, which needs its creator-class figure.
    // Same accounts and checks as before (PDA, owner, market, wrapper, fresh snap_slot); only
    // the read moved up from the pricing arm.
    //
    // GH#309 tombstone: the wrapper cannot refresh the ledger of a closed market, but the ledger
    // survives CloseSlab and its `creator_paid_to_stake` is final. Read it raw, exactly as tag 29
    // does on a tombstone (`v5_read_units_closed`), so the booking below uses the units figure and
    // not the seed cap (#313 gate condition 3 / F-3). It is not used for pricing (see below).
    let first_loss_v5 = !pool.tranche_enabled() && pool.is_first_loss();
    let v5_units = if first_loss_v5 && !post_close {
        Some(v5_read_units(
            pool,
            user,
            fee_slab.ok_or(ProgramError::NotEnoughAccountKeys)?,
            v5_units_ai.ok_or(ProgramError::NotEnoughAccountKeys)?,
            v5_wrapper_ai.ok_or(ProgramError::NotEnoughAccountKeys)?,
            v5_system_ai.ok_or(ProgramError::NotEnoughAccountKeys)?,
        )?)
    } else {
        None
    };
    let closed_units = if first_loss_v5 && post_close {
        v5_read_units_closed(pool, v5_units_ai.ok_or(ProgramError::NotEnoughAccountKeys)?)?
    } else {
        None
    };

    // GH#311 (close-out line): a permissionless direct wrapper tag 41 may already have paid a
    // Resolved market's insurance into pool.vault. Book it now, exactly as tag 29 would, so this
    // withdrawal is not priced against unbooked value (the creator's close-out share stays
    // unbooked for tag 29 to forward). On a tombstone this also books what AdminCloseSlab
    // reserved above the creator's true share (it reserves the seed cap alone).
    let creator_class_released = match v5_units.or(closed_units) {
        Some(u) => Some(u64::try_from(u.creator_paid_to_stake).map_err(|_| StakeError::Overflow)?),
        None => None,
    };
    book_terminal_surplus_before_pricing(pool, vault, fee_slab, creator_class_released)?;

    // PERC-303: Determine withdrawal amount based on tranche
    let withdrawal_amount = if pool.tranche_enabled() && is_junior {
        // Junior withdrawal: valued against junior sub-pool after loss absorption.
        // effective_junior_balance() deducts insurance losses that junior absorbs first,
        // so junior LP holders correctly receive a reduced payout when the pool lost funds.
        let junior_lp = pool.junior_total_lp();
        let junior_bal = pool.effective_junior_balance();
        crate::math::calc_junior_collateral_for_withdraw(junior_lp, junior_bal, lp_amount)
            .ok_or(StakeError::Overflow)?
    } else if pool.tranche_enabled() {
        // Senior withdrawal when tranches are active: valued against senior
        // sub-pool only (senior_balance / senior_lp_supply), NOT the global pool.
        // Using global pool formula would mix junior collateral into the senior
        // valuation, allowing senior holders to extract junior-backed funds.
        let senior_lp = pool.senior_total_lp();
        let senior_bal = pool.senior_balance().ok_or(StakeError::Overflow)?;
        crate::math::calc_senior_collateral_for_withdraw(senior_lp, senior_bal, lp_amount)
            .ok_or(StakeError::Overflow)?
    } else if pool.is_first_loss() {
        // v5: pool value = liquid + deployed units at the wrapper's EXIT (free) reading (the
        // lower one), so a leaver never takes more than its share; the payout must fit the
        // LIQUID value (the deployed part returns through a sync recovery on a healthy market).
        //
        // GH#309: after CloseSlab there is no live market to read units from -- and nothing
        // left to read. The wrapper only closes a TERMINAL market, and stake tag 29
        // (RecoverTerminalInsurance) books the recovered insurance into `total_returned`,
        // so it is already counted by `total_pool_value()` below. Price against the liquid
        // value alone. This is the conservative direction: `pv = liquid + deployed >=
        // liquid`, so a zero `deployed` can only pay LESS than the live path, never more,
        // and `liquid_withdrawal_ok` still caps the payout at the vault's real balance.
        let deployed = if post_close {
            0
        } else {
            // The ledger was read above (this arm is reached only without tranches).
            let units = v5_units.ok_or(StakeError::InsuranceUnitsInvalid)?;
            crate::math::deployed_value(units.units_stake, units.units_total, units.snap_free)
                .ok_or(StakeError::Overflow)?
        };
        let liquid = pool.total_pool_value().ok_or(StakeError::Overflow)?;
        let pv = crate::math::pool_value_v5(liquid, deployed).ok_or(StakeError::Overflow)?;
        let w = crate::math::calc_collateral_for_withdraw(pool.total_lp_supply, pv, lp_amount)
            .ok_or(StakeError::Overflow)?;
        if !crate::math::liquid_withdrawal_ok(w, liquid, token_balance(vault)?) {
            msg!(
                "Withdraw: {} exceeds the liquid value {} (deployed {}); sync recovers it on a healthy market",
                w,
                liquid,
                deployed
            );
            return Err(StakeError::LiquidityBufferExhausted.into());
        }
        w
    } else {
        // No tranches: valued against full global pool
        pool.calc_collateral_for_withdraw(lp_amount)
            .ok_or(StakeError::Overflow)?
    };
    // D8 / #318 MATURITY GATE: LP minted within `MATURITY_GATE_SLOTS` of the market's terminal
    // does not share in the close-out surplus: the young part of this burn is paid at most what
    // it cost; the rest stays in the pool for the LP that stays. Tranche pools are not gated
    // (they refuse deposits while growth is pending, `PendingCloseoutGrowth`).
    let (withdrawal_amount, young_burned, cost_burned) = if pool.tranche_enabled() {
        (withdrawal_amount, 0u64, 0u64)
    } else {
        let terminal_slot = terminal_slot_for_gate(pool, fee_slab)?;
        let dep_ref = deposit_pda.try_borrow_data()?;
        let dep = deposit_from_data(&dep_ref[..])?;
        let (haircut, yb, cb) = crate::math::maturity_haircut(
            (dep.young_lp(), dep.young_cost(), dep.young_slot()),
            dep.lp_amount,
            lp_amount,
            withdrawal_amount,
            terminal_slot,
            state::MATURITY_GATE_SLOTS,
        );
        if haircut > 0 {
            msg!(
                "Withdraw: maturity gate: {} of the payout is close-out surplus on LP minted within {} slots of the terminal; it stays in the pool",
                haircut,
                state::MATURITY_GATE_SLOTS
            );
        }
        (withdrawal_amount - haircut, yb, cb)
    };
    let fully_wiped_junior_exit = pool.tranche_enabled()
        && is_junior
        && pool.effective_junior_balance() == 0
        && withdrawal_amount == 0;

    if withdrawal_amount == 0 && !fully_wiped_junior_exit {
        return Err(StakeError::ZeroAmount.into());
    }

    // PERC-313: High-water mark floor enforcement.
    // A fully-wiped junior exit has zero collateral payout and cannot reduce TVL,
    // so HWM should not block the LP burn/deposit cleanup path.
    if pool.hwm_enabled() && !fully_wiped_junior_exit {
        let current_tvl = pool.total_pool_value().ok_or(StakeError::Overflow)?;
        let hwm = pool.refresh_hwm(clock.epoch, current_tvl);
        let post_tvl = current_tvl
            .checked_sub(withdrawal_amount)
            .ok_or(StakeError::Overflow)?;
        if !crate::math::hwm_withdrawal_allowed(post_tvl, hwm, pool.hwm_floor_bps()) {
            msg!(
                "HWM block: post_tvl={} < floor(hwm={}, bps={})",
                post_tvl,
                hwm,
                pool.hwm_floor_bps()
            );
            return Err(StakeError::WithdrawalBelowHwmFloor.into());
        }
    }

    // Burn LP tokens from user
    invoke(
        &crate::spl_token::burn(
            token_program.key,
            user_lp_ata.key,
            lp_mint.key,
            user.key,
            &[],
            lp_amount,
        )?,
        &[
            user_lp_ata.clone(),
            lp_mint.clone(),
            user.clone(),
            token_program.clone(),
        ],
    )?;

    // Transfer collateral: vault → user ATA (single transfer)
    // BUG-10: Use the vault_authority_bump stored in pool state rather than calling
    // find_program_address, which is a compute-intensive PDA search (iterates until
    // it finds a valid bump).  The bump is stored at InitPool time and never changes.
    // We add a debug assertion to catch any drift between stored and derived values.
    let vault_auth_bump = pool.vault_authority_bump;
    // FINDING-11: Always verify vault_authority_bump matches the derived value.
    // Previously this was gated on #[cfg(debug_assertions)] so production builds
    // would silently use a corrupted bump and produce an invalid PDA seed, causing
    // the invoke_signed to fail with an opaque error rather than a clear security check.
    // The cost of one find_program_address call per withdrawal is acceptable for security.
    {
        let (_, derived_bump) = state::derive_vault_authority(program_id, pool_pda.key);
        if vault_auth_bump != derived_bump {
            msg!(
                "Error: stored vault_authority_bump ({}) does not match derived bump ({}) — state corruption",
                vault_auth_bump,
                derived_bump
            );
            return Err(StakeError::InvalidPda.into());
        }
    }
    let vault_auth_seeds: &[&[u8]] = &[b"vault_auth", pool_pda.key.as_ref(), &[vault_auth_bump]];

    if withdrawal_amount > 0 {
        invoke_signed(
            &crate::spl_token::transfer(
                token_program.key,
                vault.key,
                user_ata.key,
                vault_auth.key,
                &[],
                withdrawal_amount,
            )?,
            &[
                vault.clone(),
                user_ata.clone(),
                vault_auth.clone(),
                token_program.clone(),
            ],
            &[vault_auth_seeds],
        )?;
    }

    // Update pool totals
    pool.total_withdrawn = pool
        .total_withdrawn
        .checked_add(withdrawal_amount)
        .ok_or(StakeError::Overflow)?;
    pool.total_lp_supply = pool
        .total_lp_supply
        .checked_sub(lp_amount)
        .ok_or(StakeError::Overflow)?;

    // Update tranche-specific state if junior
    if pool.tranche_enabled() && is_junior {
        let junior_lp_before = pool.junior_total_lp();
        let new_junior_lp = junior_lp_before
            .checked_sub(lp_amount)
            .ok_or(StakeError::Overflow)?;
        pool.set_junior_total_lp(new_junior_lp);

        if new_junior_lp == 0 {
            // #161 (fair-recovery): the LAST junior is exiting. Any insurance loss it
            // absorbed (L = junior_balance − effective_junior_balance) is now FORFEITED —
            // the junior took its marked-down payout and left, so a later ReturnInsurance
            // of that portion must NOT windfall to senior (which was protected). REALIZE it:
            // settle the junior portion (`total_returned += L`, capped at total_flushed so it
            // can never exceed it) and record it in `realized_junior_loss` (which
            // total_pool_value() subtracts). Net effect on total_pool_value() is zero at exit
            // (the +L from total_returned cancels the −L from realized_junior_loss), so senior
            // is unchanged here; but it caps any future return so the recovered tokens sit as
            // DEAD value instead of inflating senior. Also lifts the deposit gate for the
            // settled portion (net_loss drops). Must compute L BEFORE zeroing junior_balance.
            let net_loss = pool.total_flushed.saturating_sub(pool.total_returned);
            if net_loss > 0 {
                let forfeited = pool
                    .junior_balance()
                    .saturating_sub(pool.effective_junior_balance());
                // forfeited <= junior's share of net_loss <= net_loss, so total_returned + forfeited
                // <= total_flushed (no over-settle); cap defensively all the same.
                let forfeited = forfeited.min(net_loss);
                if forfeited > 0 {
                    pool.total_returned = pool
                        .total_returned
                        .checked_add(forfeited)
                        .ok_or(StakeError::Overflow)?;
                    pool.set_realized_junior_loss(
                        pool.realized_junior_loss()
                            .checked_add(forfeited)
                            .ok_or(StakeError::Overflow)?,
                    );
                    msg!(
                        "Last junior exit: realized (forfeited) junior loss {} (settled; not recoverable to senior)",
                        forfeited
                    );
                }
            }
            // All junior LP withdrawn — zero out the raw balance.
            // withdrawal_amount is derived from effective_junior_balance (loss-adjusted)
            // but junior_balance stores the raw (non-adjusted) value.  Subtracting
            // the loss-adjusted amount from the raw balance leaves a residual that
            // grows with each withdrawal during a loss period.  When insurance is
            // later returned, this orphaned balance blocks new junior deposits
            // (supply=0 but value>0) and locks tokens permanently in the vault.
            pool.set_junior_balance(0);
        } else {
            // Decrease junior_balance by withdrawal_amount (the loss-adjusted
            // collateral actually leaving the vault), NOT by a proportional share
            // of the raw balance.
            //
            // During active insurance loss, withdrawal_amount < proportional raw
            // share because it is based on effective_junior_balance (post-loss).
            // Using the larger proportional raw decrease causes gross_senior
            // (= gross_pool - junior_balance) to inflate after each junior
            // withdrawal, making distribute_loss over-penalize remaining juniors.
            // The last junior withdrawer can receive zero even though they hold
            // a fair share of the effective pool.
            //
            // By subtracting withdrawal_amount from both total_withdrawn (above)
            // and junior_balance here, gross_senior stays constant across partial
            // junior withdrawals, preserving per-LP effective value.
            pool.set_junior_balance(
                pool.junior_balance()
                    .checked_sub(withdrawal_amount)
                    .ok_or(StakeError::Overflow)?,
            );
        }
    }

    // Update deposit PDA
    let mut deposit_data_mut = deposit_pda.try_borrow_mut_data()?;
    let deposit_mut = deposit_from_data_mut(&mut deposit_data_mut[..])?;
    deposit_mut.lp_amount = deposit_mut
        .lp_amount
        .checked_sub(lp_amount)
        .ok_or(StakeError::InsufficientLpTokens)?;

    // #155: once the position is fully withdrawn, reset the record's init + tranche
    // flag so the (pool,user) PDA can be reused for EITHER tranche on the next deposit.
    // Without this, _reserved[8] (the junior flag) and is_initialized persist, so PERC-303's
    // anti-mixing guard permanently blocks the wallet from depositing into the OTHER tranche
    // (and a junior who fully exits can never go senior, or vice-versa). Safe vs PERC-303:
    // mixing requires a RESIDUAL liened position; with lp_amount == 0 there is nothing to mix.
    // Metadata-only — touches no token/LP/accounting field. The deposit re-init path
    // (process_deposit / process_deposit_junior) correctly re-initializes a zeroed record.
    if young_burned > 0 {
        let (yl, yc, ys) = (
            deposit_mut.young_lp(),
            deposit_mut.young_cost(),
            deposit_mut.young_slot(),
        );
        deposit_mut.set_young(
            yl.saturating_sub(young_burned),
            yc.saturating_sub(cost_burned),
            ys,
        );
    }

    if deposit_mut.lp_amount == 0 {
        deposit_mut.is_initialized = 0;
        deposit_mut._reserved[8] = 0;
        deposit_mut.set_young(0, 0, 0);
    }

    if pool.tranche_enabled() && is_junior {
        msg!(
            "Junior withdrew {} collateral, burned {} LP tokens",
            withdrawal_amount,
            lp_amount
        );
    } else {
        msg!(
            "Withdrew {} collateral, burned {} LP tokens",
            withdrawal_amount,
            lp_amount
        );
    }

    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 3: FlushToInsurance — REMOVED in v5 (Phase 4 item 6)
// ═══════════════════════════════════════════════════════════════
//
// The creator-admin flush let `pool.admin` (the market creator) move stakers' funds into
// the insurance that protects the creator's own LP / junior: a conflict of interest, and
// the insurance it created had no owner. v5 replaces it with the permissionless,
// rate-limited `SyncInsuranceDeployment` (tag 31), which deploys toward a target share of
// pool value through the wrapper's insurance-unit ledger. Tag 3 returns `DeprecatedV5`
// (dispatch below). I-S1 (restated after S1, security review S-L1 2026-10-14): no
// admin-signed path moves BOOKED pool value anywhere but to stakers. The one path that pays
// `pool.admin` is RecoverTerminalInsurance's close-out forward (`StakePool::
// closeout_creator_share`): capped at the vault balance minus booked pool value AND, in total,
// at the seed recorded at bind (less what was already forwarded). Only unbooked terminal
// surplus, never more than the creator's seed, can go there.
// Proof property: `kani_closeout_settlement_conserves` asserts `v1 >= v0`.

// ═══════════════════════════════════════════════════════════════
// 4: UpdateConfig
// ═══════════════════════════════════════════════════════════════

fn process_update_config(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    new_cooldown_slots: Option<u64>,
    new_deposit_cap: Option<u64>,
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();

    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    // BUG-5: Validate pool account is owned by this program before reading it.
    // Without this, an attacker could pass a crafted account and manipulate config
    // without an authentic pool PDA.
    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;
    validate_account_writable(pool_pda)?; // N-4: update_config mutates pool state

    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    // AUDIT MED-4: validate discriminator on UpdateConfig
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    // FINDING-5: Validate pool version on UpdateConfig.
    validate_pool_version(pool)?;
    if pool.admin != admin.key.to_bytes() {
        return Err(StakeError::Unauthorized.into());
    }

    if let Some(cooldown) = new_cooldown_slots {
        validate_cooldown_slots(cooldown)?;
        // #242: a cooldown INCREASE is the capital-lock vector — route it through the
        // two-phase timelock (ProposeCooldownIncrease → CommitCooldownIncrease) so LP
        // holders get a ≥48h exit window. Decreases / unchanged are LP-friendly and stay
        // immediate.
        if cooldown > pool.cooldown_slots {
            return Err(StakeError::CooldownIncreaseRequiresTimelock.into());
        }
        pool.cooldown_slots = cooldown;
    }
    if let Some(cap) = new_deposit_cap {
        // deposit_cap can be 0 (unlimited) or any positive value
        // no validation needed, u64 can't be negative
        pool.deposit_cap = cap;
    }

    msg!("Pool config updated");
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 5: ProposeAdmin — step 1 of two-step admin rotation
// ═══════════════════════════════════════════════════════════════

/// The CURRENT admin proposes a new admin. Writes pool.pending_admin; grants the
/// proposed admin NO authority until they call AcceptAdmin. Proposing the zero
/// pubkey cancels an outstanding proposal. Mirrors the wrapper's authority-gated
/// rotation style (current authority must sign), using the safe propose/accept
/// idiom so a transfer can never strand the pool on a key nobody controls.
fn process_propose_admin(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    new_admin: [u8; 32],
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    // Validate pool account before bytemuck reinterpretation (matches every
    // other admin path).
    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;
    validate_account_writable(pool_pda)?; // N-4: propose_admin mutates pending_admin

    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    validate_pool_version(pool)?;
    if pool.admin != admin.key.to_bytes() {
        return Err(StakeError::Unauthorized.into());
    }

    pool.pending_admin = new_admin;

    if new_admin == [0u8; 32] {
        msg!("ProposeAdmin: pending admin proposal cancelled");
    } else {
        msg!("ProposeAdmin: new admin proposed (awaiting AcceptAdmin)");
    }
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 6: AcceptAdmin — step 2 of two-step admin rotation
// ═══════════════════════════════════════════════════════════════

/// The PENDING admin accepts the rotation and becomes admin. Requires an
/// outstanding proposal (pending_admin != 0) and the signer to equal
/// pending_admin. Clears pending_admin on success. Because the new admin must
/// sign here, ownership can never be handed to a key that cannot act.
fn process_accept_admin(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let new_admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;

    if !new_admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;
    validate_account_writable(pool_pda)?; // N-4: accept_admin mutates pool.admin

    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    validate_pool_version(pool)?;

    // There must be an outstanding proposal to accept.
    if pool.pending_admin == [0u8; 32] {
        return Err(StakeError::NoPendingAdmin.into());
    }
    // Only the proposed admin may accept.
    if pool.pending_admin != new_admin.key.to_bytes() {
        return Err(StakeError::Unauthorized.into());
    }

    pool.admin = pool.pending_admin;
    pool.pending_admin = [0u8; 32];

    msg!("AcceptAdmin: admin rotation complete");
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 7: ProposeCooldownIncrease — step 1 of the #242 cooldown-increase timelock
// ═══════════════════════════════════════════════════════════════

/// The admin proposes a NEW (larger) `cooldown_slots`. Records the pending value and
/// the current slot; the increase does not take effect until CommitCooldownIncrease is
/// called after TIMELOCK_SLOTS have elapsed — guaranteeing LP holders a ≥48h exit window
/// before withdrawals can be slowed. Re-proposing overwrites the pending value AND resets
/// the timer (the new, longer window applies). A decrease/unchanged value is rejected here
/// (those go through UpdateConfig immediately).
///
/// Accounts:
///   0. `[signer]` Admin
///   1. `[writable]` Pool PDA
///   2. `[]` Clock sysvar
fn process_propose_cooldown_increase(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    new_cooldown_slots: u64,
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let clock_sysvar = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;
    validate_account_writable(pool_pda)?;

    let clock = Clock::from_account_info(clock_sysvar)?;

    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    validate_pool_version(pool)?;
    if pool.admin != admin.key.to_bytes() {
        return Err(StakeError::Unauthorized.into());
    }

    // Same absolute cap as the immediate path.
    validate_cooldown_slots(new_cooldown_slots)?;
    // Propose is ONLY for increases; a decrease/unchanged value goes through UpdateConfig.
    if new_cooldown_slots <= pool.cooldown_slots {
        return Err(StakeError::CooldownIncreaseRequiresTimelock.into());
    }

    pool.set_pending_cooldown_slots(new_cooldown_slots);
    // clock.slot is never 0 on a live chain, so it is a safe "active proposal" sentinel.
    pool.set_cooldown_proposed_at_slot(clock.slot);

    msg!("ProposeCooldownIncrease: pending; commit after TIMELOCK_SLOTS");
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 8: CommitCooldownIncrease — step 2 of the #242 cooldown-increase timelock
// ═══════════════════════════════════════════════════════════════

/// Applies a previously-proposed cooldown increase, but ONLY after TIMELOCK_SLOTS have
/// elapsed since the proposal. Clears the pending state on success.
///
/// Accounts:
///   0. `[signer]` Admin
///   1. `[writable]` Pool PDA
///   2. `[]` Clock sysvar
fn process_commit_cooldown_increase(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let clock_sysvar = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;
    validate_account_writable(pool_pda)?;

    let clock = Clock::from_account_info(clock_sysvar)?;

    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    validate_pool_version(pool)?;
    if pool.admin != admin.key.to_bytes() {
        return Err(StakeError::Unauthorized.into());
    }

    let proposed_at = pool.cooldown_proposed_at_slot();
    if proposed_at == 0 {
        return Err(StakeError::NoPendingCooldownProposal.into());
    }
    if !timelock_window_elapsed(proposed_at, TIMELOCK_SLOTS, clock.slot)? {
        return Err(StakeError::TimelockNotElapsed.into());
    }

    let pending = pool.pending_cooldown_slots();
    // Defensive re-validation: the cap may matter even though propose enforced it.
    validate_cooldown_slots(pending)?;

    pool.cooldown_slots = pending;
    pool.set_pending_cooldown_slots(0);
    pool.set_cooldown_proposed_at_slot(0);

    msg!("CommitCooldownIncrease: applied");
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 9: CancelCooldownIncrease — withdraw a pending #242 cooldown proposal
// ═══════════════════════════════════════════════════════════════

/// The admin cancels an outstanding cooldown-increase proposal, clearing the pending
/// state. No clock needed.
///
/// Accounts:
///   0. `[signer]` Admin
///   1. `[writable]` Pool PDA
fn process_cancel_cooldown_increase(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;
    validate_account_writable(pool_pda)?;

    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    validate_pool_version(pool)?;
    if pool.admin != admin.key.to_bytes() {
        return Err(StakeError::Unauthorized.into());
    }

    if pool.cooldown_proposed_at_slot() == 0 {
        return Err(StakeError::NoPendingCooldownProposal.into());
    }
    pool.set_pending_cooldown_slots(0);
    pool.set_cooldown_proposed_at_slot(0);

    msg!("CancelCooldownIncrease: pending proposal cleared");
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 19: BindInsuranceAuthority — one-time bind of the v16 market's
// insurance_authority to our vault_auth PDA (see cpi::cpi_bind_insurance_authority)
// ═══════════════════════════════════════════════════════════════

/// Bind — two-CPI sequence that moves insurance_authority AND insurance_operator
/// to the vault_auth PDA. Together these close BOTH drain paths in tag-57
/// WithdrawInsuranceAsset:
///
///   (a) local_authorized = insurance_operator == operator → BLOCKED (operator=PDA≠admin)
///   (b) admin_shutdown_authorized path → BLOCKED by D-STAKE-1 guard when
///       insurance_authority != zero AND by the asset_index==0 guard.
///
/// After this call:
///   - insurance_authority == vault_auth PDA
///   - insurance_operator  == vault_auth PDA
///
/// The admin can still rotate these back IF they retain asset_admin. To irrevocably
/// close this path, call BurnAssetAdmin (tag 21) AFTER this instruction. Together
/// BindInsuranceAuthority + BurnAssetAdmin form the COMPLETE secure-bind sequence.
///
/// NOTE: the two CPIs are split from the admin-burn because BurnAssetAdmin is
/// irreversible and only needed once per market. On a redeploy, rotate authority
/// and operator back to admin first, bind from the new program, and only then call
/// BurnAssetAdmin when the new bind is final.
/// authfreeze-d5d3ee7: `InsuranceAuthorityFrozen` (50) when the wrapper market `slab` (owned by
/// `percolator_program`, pinned layout) has asset 0's insurance authority/operator FROZEN (p4_flags bit 4).
/// Unknown layouts are left to the wrapper, which enforces the freeze itself.
fn refuse_if_insurance_auth_frozen(
    slab: &AccountInfo,
    percolator_program: &AccountInfo,
    what: &str,
) -> ProgramResult {
    if slab.owner != percolator_program.key {
        return Ok(());
    }
    let frozen = state::read_wrapper_insurance_auth_frozen(&slab.try_borrow_data()?);
    if frozen == Some(true) {
        msg!("{}: asset 0's insurance authority is frozen (bound to vault_auth at market creation)", what);
        return Err(StakeError::InsuranceAuthorityFrozen.into());
    }
    Ok(())
}

/// authfreeze-d5d3ee7 round 2: on a pinned-layout wrapper market whose asset-0 insurance keys are FROZEN
/// (wrapper p4_flags bit 4, set by a freeze-aware wrapper's InitMarket), both keys must be `vault_auth`
/// (this pool's); otherwise `InsuranceAuthorityFrozen` (50). Returns whether the market is frozen. An
/// unfrozen or unpinned market returns `Ok(false)` (the pre-freeze flow; the wrapper decides). The caller
/// has already checked that `slab` is owned by the pool's wrapper program.
fn refuse_unless_frozen_to(slab: &AccountInfo, vault_auth: &Pubkey, what: &str) -> Result<bool, ProgramError> {
    let data = slab.try_borrow_data()?;
    if state::read_wrapper_insurance_auth_frozen(&data) != Some(true) {
        return Ok(false);
    }
    let (authority, operator) =
        state::read_wrapper_asset0_insurance_keys(&data).ok_or(StakeError::UnsupportedWrapperLayout)?;
    let va = vault_auth.to_bytes();
    if authority != va || operator != va {
        msg!("{}: asset 0's insurance authority is frozen to a key that is not this pool's vault_auth", what);
        return Err(StakeError::InsuranceAuthorityFrozen.into());
    }
    Ok(true)
}

fn process_bind_insurance_authority(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let vault_auth = next_account_info(accounts_iter)?;
    let slab = next_account_info(accounts_iter)?;
    let percolator_program = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    // Validate pool account before bytemuck reinterpretation.
    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;

    // Read pool and copy out the fields we need so the borrow is released before the CPIs.
    // The pool is written only for a v5 pool (FIRST_LOSS or FEE_ONLY: the seed record below).
    let (pool_slab, pool_percolator, v5_pool, net_deployed, vault_auth_bump_stored, seed_recorded) = {
        let pool_data = pool_pda.try_borrow_data()?;
        let pool = pool_from_data(&pool_data[..])?;
        if pool.is_initialized != 1 {
            return Err(StakeError::NotInitialized.into());
        }
        if !pool.validate_discriminator() {
            return Err(StakeError::InvalidAccount.into());
        }
        validate_pool_version(pool)?;
        // Admin-gated: only the pool admin may bind. At bind time the admin must
        // be the current insurance_authority and insurance_operator (bootstrapped
        // to marketauth=admin at InitMarket). Any divergence causes the wrapper
        // CPI to reject with Unauthorized.
        if pool.admin != admin.key.to_bytes() {
            return Err(StakeError::Unauthorized.into());
        }
        // GH#329: insurance LP pools only. RecoverTerminalInsurance and the terminal deposit gate
        // and booking are mode-0 only, so a trading LP pool (mode 1) would record a creator seed
        // it can never return and book the recovered insurance as fees.
        if pool.pool_mode != 0 {
            msg!("BindInsuranceAuthority: not valid for trading LP pools (mode 1)");
            return Err(StakeError::InvalidPoolMode.into());
        }
        (
            pool.slab,
            pool.percolator_program,
            pool.is_v5_risk_mode(),
            pool.total_flushed
                .saturating_sub(pool.total_recovered_from_wrapper),
            pool.vault_authority_bump,
            pool.creator_seed_recorded(),
        )
    };

    // Bind to the pool's recorded market + wrapper program (prevents pointing the
    // bind at an attacker-supplied market/program).
    if pool_slab != slab.key.to_bytes() {
        return Err(StakeError::InvalidPda.into());
    }
    if pool_percolator != percolator_program.key.to_bytes() {
        return Err(StakeError::InvalidPercolatorProgram.into());
    }
    // authfreeze-d5d3ee7 round 2 (Toly `Market.insuranceAuth` is birth-frozen): a freeze-aware wrapper's
    // InitMarket already bound asset 0's insurance authority + operator to this pool's `vault_auth` and
    // FROZE them, so Bind makes NO CPI: it verifies the keys (`vault_auth` from the bump InitPool stored:
    // one `create_program_address`, no bump search) and records the creator's seed ONCE. A second Bind
    // is refused (50) so the seed cannot be re-measured later. A market frozen to any other key: 50.
    let frozen = slab.owner == percolator_program.key
        && state::read_wrapper_insurance_auth_frozen(&slab.try_borrow_data()?) == Some(true);
    if frozen {
        let va = Pubkey::create_program_address(
            &[b"vault_auth", pool_pda.key.as_ref(), &[vault_auth_bump_stored]],
            program_id,
        )
        .map_err(|_| StakeError::InvalidPda)?;
        if *vault_auth.key != va {
            return Err(StakeError::InvalidPda.into());
        }
        refuse_unless_frozen_to(slab, &va, "BindInsuranceAuthority")?;
        if seed_recorded {
            msg!("BindInsuranceAuthority: already bound (the creator seed is recorded once)");
            return Err(StakeError::InsuranceAuthorityFrozen.into());
        }
    }

    // CLOSE-OUT RULE (2026-10-14, every v5 risk mode): record the creator's insurance seed = the
    // creator's OWN money in the fund at the moment the pool takes custody of it (M-1 / M-1b,
    // security reviews 2026-10-14): ASSET 0's budgeted insurance (what its authority/operator
    // could withdraw) net of reserved credit, capped by insurance and the vault
    // (`math::creator_seed_at_bind`); single-asset markets only, no stale K/F cohort. Other parties'
    // claims inside the engine insurance (protocol / LP / staker-reserve / creator fee legs,
    // unrouted rent, reserved credit) are NOT the creator's seed. Before this bind the admin is
    // the insurance authority; after it only `vault_auth` can top up (wrapper tag 9
    // `expect_live_authority`) or withdraw. Read from the pinned layout only (fail closed),
    // BEFORE the CPIs (they do not move insurance). Other parties' claims (fee legs, rent,
    // reserved credit) are SUBTRACTED, not refused on: the creator cannot clear them. The bind
    // DOES refuse two states: a multi-asset market (48; never recoverable for that market. M-4:
    // unreachable for pools created by this build, since InitPool refuses unless the market is
    // single-asset with permissionless init fee 0, which then can never change) and a stale K/F cohort on
    // asset 0 (44; retry in one transaction: crank to the current slot, refresh every positioned
    // asset-0 account, then bind; or bind before the market has any position, L-4).
    // `net_deployed` (staker principal flushed and not yet recovered) is subtracted: on a pre-freeze
    // market it is 0 here (the wrapper refused `vault_auth` top-ups until the bind), but on a
    // born-frozen market `vault_auth` is the authority from InitMarket, so a FIRST_LOSS sync can
    // deploy before this bind (authfreeze r3, council round-2 finding 8); subtracting it keeps that
    // staker principal out of the creator seed. The pool account must be writable for every v5 pool.
    let creator_seed = if v5_pool {
        validate_account_writable(pool_pda)?;
        if slab.owner != percolator_program.key {
            return Err(ProgramError::IllegalOwner);
        }
        let b = state::read_wrapper_bind_insurance(&slab.try_borrow_data()?)
            .ok_or(StakeError::UnsupportedWrapperLayout)?;
        // M-1b: the pool takes custody of ASSET 0's insurance only. On a multi-asset market other
        // assets' budgets belong to their own authorities (and FIRST_LOSS cannot unitise one).
        if b.max_market_slots != 1 {
            msg!("BindInsuranceAuthority: v5 pools bind single-asset markets only");
            return Err(StakeError::MultiAssetMarketNotSupported.into());
        }
        // M-1b LOW: a stale K/F cohort on asset 0 carries a hidden loss reservation the wrapper
        // keeps out of withdrawals; this program cannot compute it, so wait for the cohort to be
        // settled (a crank) rather than count it as the creator's seed.
        if b.asset0_stale_long != 0 || b.asset0_stale_short != 0 {
            msg!("BindInsuranceAuthority: asset 0 has a stale K/F cohort; crank, then bind");
            return Err(StakeError::InsuranceReadingsDiverged.into());
        }
        Some(crate::math::creator_seed_at_bind(
            b.insurance,
            b.vault,
            b.credit_reserved,
            b.asset0_budget_remaining,
            net_deployed,
        ))
    } else {
        None
    };

    if frozen {
        if let Some(seed) = creator_seed {
            let mut pool_data = pool_pda.try_borrow_mut_data()?;
            let pool = pool_from_data_mut(&mut pool_data[..])?;
            pool.record_creator_seed(seed);
            msg!(
                "BindInsuranceAuthority: born-frozen market; creator seed recorded = {} atoms",
                pool.creator_seed_atoms()
            );
        }
        return Ok(());
    }

    // Pre-freeze wrapper (asset 0's insurance keys not frozen at birth): the two rotation CPIs.
    // Derive + verify the vault_auth PDA (the new authority for both CPIs).
    let (expected_vault_auth, vault_auth_bump) =
        state::derive_vault_authority(program_id, pool_pda.key);
    if *vault_auth.key != expected_vault_auth {
        return Err(StakeError::InvalidPda.into());
    }

    let vault_auth_seeds: &[&[u8]] = &[b"vault_auth", pool_pda.key.as_ref(), &[vault_auth_bump]];

    // CPI 1: bind insurance_authority (kind=1) → vault_auth PDA.
    // Admin is the current insurance_authority; PDA co-signs via invoke_signed.
    cpi::cpi_bind_insurance_authority(
        percolator_program,
        admin,      // current insurance_authority (== admin at bootstrap)
        vault_auth, // new authority (PDA), signed via invoke_signed
        slab,       // market
        vault_auth_seeds,
    )?;

    // CPI 2: bind insurance_operator (kind=2) → vault_auth PDA.
    // Admin is the current insurance_operator (bootstrapped to marketauth=admin).
    // PDA co-signs as the new operator via invoke_signed. After this, admin cannot
    // pass local_authorized in WithdrawInsuranceAsset (tag 57) because
    // insurance_operator != admin.
    cpi::cpi_bind_insurance_operator(
        percolator_program,
        admin,      // current insurance_operator (== admin at bootstrap)
        vault_auth, // new operator (PDA), signed via invoke_signed
        slab,       // market
        vault_auth_seeds,
    )?;

    if let Some(seed) = creator_seed {
        let mut pool_data = pool_pda.try_borrow_mut_data()?;
        let pool = pool_from_data_mut(&mut pool_data[..])?;
        // A FEE_ONLY re-bind after a rotate-back (tag 20, only before BurnAssetAdmin) overwrites
        // the record: while unbound the creator controlled the whole fund again. FIRST_LOSS
        // cannot rotate back, so its record is written once.
        pool.record_creator_seed(seed);
        msg!(
            "BindInsuranceAuthority: creator seed recorded = {} atoms (engine insurance at bind)",
            pool.creator_seed_atoms()
        );
    }

    msg!("BindInsuranceAuthority: insurance_authority + insurance_operator bound to vault_auth PDA — local_authorized drain path blocked. Call BurnAssetAdmin (tag 21) to irrevocably seal.");
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 21: BurnAssetAdmin — irrevocably remove admin's rotate-back capability
// ═══════════════════════════════════════════════════════════════

/// BurnAssetAdmin burns the market's asset_admin (kind=0) to [0;32], permanently
/// removing the admin's ability to rotate insurance_operator (or any other per-asset
/// authority) back to an admin-controlled key.
///
/// This is the FINAL HARDENING step of the secure-bind sequence:
///   1. BindInsuranceAuthority — moves authority + operator to PDA
///   2. BurnAssetAdmin         — burns the admin's rotate-back escape hatch and
///      records the finality in stake state
///
/// After BurnAssetAdmin:
///   - asset_admin == [0;32] (no key can rotate per-asset authorities for this asset)
///   - Only the current holder of each authority can self-rotate it
///   - The PDA (vault_auth) stays the insurance_authority and insurance_operator
///     unless rotation happened before the burn
///
/// IRREVERSIBILITY: asset_admin [0;32] can never be restored. This is intentional.
/// Once burned, the secure state is locked. Only call this when committed.
///
/// IDEMPOTENT GUARD: call this EXACTLY ONCE per market. Calling it when asset_admin
/// is already zero causes a wrapper Unauthorized error (the wrapper's
/// expect_live_authority check fails on a zero key — it cannot sign).
///
/// Accounts:
///   0. `[signer, writable]` Admin (current asset_admin == pool.admin)
///   1. `[writable]` Pool PDA (records that asset_admin has been burned)
///   2. `[]` Vault authority PDA (placeholder new_authority slot — not checked for burn)
///   3. `[writable]` Slab / market account (wrapper-owned)
///   4. `[]` Percolator program
fn process_burn_asset_admin(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let vault_auth = next_account_info(accounts_iter)?;
    let slab = next_account_info(accounts_iter)?;
    let percolator_program = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    validate_account_writable(pool_pda)?;
    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;

    let (pool_slab, pool_percolator) = {
        let pool_data = pool_pda.try_borrow_data()?;
        let pool = pool_from_data(&pool_data[..])?;
        if pool.is_initialized != 1 {
            return Err(StakeError::NotInitialized.into());
        }
        if !pool.validate_discriminator() {
            return Err(StakeError::InvalidAccount.into());
        }
        validate_pool_version(pool)?;
        if pool.admin != admin.key.to_bytes() {
            return Err(StakeError::Unauthorized.into());
        }
        if pool.asset_admin_burned() {
            msg!("BurnAssetAdmin: asset_admin already burned for this pool");
            return Err(StakeError::Unauthorized.into());
        }
        (pool.slab, pool.percolator_program)
    };

    if pool_slab != slab.key.to_bytes() {
        return Err(StakeError::InvalidPda.into());
    }
    if pool_percolator != percolator_program.key.to_bytes() {
        return Err(StakeError::InvalidPercolatorProgram.into());
    }

    // vault_auth is passed as a placeholder new_authority slot (not checked by the wrapper
    // when new_pubkey=[0;32]; only admin must sign as the current asset_admin).
    // We do NOT need vault_auth to be the actual vault_auth PDA here (any account works),
    // but we use it for consistency and to avoid introducing a new account slot.
    let (expected_vault_auth, _) = state::derive_vault_authority(program_id, pool_pda.key);
    if *vault_auth.key != expected_vault_auth {
        return Err(StakeError::InvalidPda.into());
    }

    // M-2 (security review 2026-10-14): burning the asset admin disables the rotate-back escape
    // for good, so it must only seal a pool that actually holds custody of the insurance: BOTH
    // asset 0's `insurance_authority` (tags 41 / 9) and `insurance_operator` (tag 57) must be
    // this pool's `vault_auth`. Otherwise a creator could rotate the operator back (tag 22),
    // burn, and keep a tag-57 drain path behind a "burned" pool and a stale seed record.
    {
        if slab.owner != percolator_program.key {
            return Err(ProgramError::IllegalOwner);
        }
        let (authority, operator) =
            state::read_wrapper_asset0_insurance_keys(&slab.try_borrow_data()?)
                .ok_or(StakeError::UnsupportedWrapperLayout)?;
        let va = expected_vault_auth.to_bytes();
        if authority != va || operator != va {
            msg!("BurnAssetAdmin: insurance authority and operator must both be the pool's vault_auth");
            return Err(StakeError::InsuranceCustodyNotBound.into());
        }
    }

    cpi::cpi_burn_asset_admin(
        percolator_program,
        admin,      // current asset_admin; signer
        vault_auth, // placeholder slot (not checked for zero-burn)
        slab,       // market
    )?;

    {
        let mut pool_data = pool_pda.try_borrow_mut_data()?;
        let pool: &mut StakePool = bytemuck::from_bytes_mut(&mut pool_data[..STAKE_POOL_SIZE]);
        pool.set_asset_admin_burned(true);
    }

    msg!("BurnAssetAdmin: asset_admin burned to zero — stake rotate-back escape permanently disabled");
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 22: RotateInsuranceOperator — PDA signs to move operator off
// ═══════════════════════════════════════════════════════════════

/// Admin-gated rotation of the market's `insurance_operator` OFF our `vault_auth`
/// PDA to an admin-specified `new_target`. CPIs UpdateAssetAuthority(kind=2,
/// new_target) with the PDA signing as the CURRENT operator (invoke_signed) and
/// `new_target` co-signing the outer tx as the NEW operator.
///
/// This is the migration escape for the insurance_operator, analogous to
/// RotateInsuranceAuthority (tag 20) for insurance_authority. The full no-lockout
/// migration sequence on a redeploy:
///   1. RotateInsuranceAuthority (tag 20): insurance_authority PDA_A → admin wallet
///   2. RotateInsuranceOperator  (tag 22): insurance_operator  PDA_A → admin wallet
///   3. Re-bind from NEW program: BindInsuranceAuthority (tags 19) binds both to PDA_B
///   4. BurnAssetAdmin once the new bind is final
///
/// Accounts:
///   0. `[signer]` Admin (must equal pool.admin — the stake-side gate)
///   1. `[]` Pool PDA
///   2. `[]` Vault authority PDA (the CURRENT operator; signed via CPI invoke_signed)
///   3. `[signer]` New target operator (co-signs the outer tx)
///   4. `[writable]` Slab / market account (wrapper-owned)
///   5. `[]` Percolator program
fn process_rotate_insurance_operator(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let vault_auth = next_account_info(accounts_iter)?;
    let new_target = next_account_info(accounts_iter)?;
    let slab = next_account_info(accounts_iter)?;
    let percolator_program = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    // The wrapper requires the NEW operator to co-sign for non-zero keys.
    if !new_target.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;

    let (pool_slab, pool_percolator, v5_pool) = {
        let pool_data = pool_pda.try_borrow_data()?;
        let pool = pool_from_data(&pool_data[..])?;
        if pool.is_initialized != 1 {
            return Err(StakeError::NotInitialized.into());
        }
        if !pool.validate_discriminator() {
            return Err(StakeError::InvalidAccount.into());
        }
        validate_pool_version(pool)?;
    // v5 (Phase 4 item 6): not on a FIRST_LOSS pool.
    if pool.is_first_loss() {
        return Err(StakeError::NotSupportedOnFirstLoss.into());
    }
        if pool.admin != admin.key.to_bytes() {
            return Err(StakeError::Unauthorized.into());
        }
        if pool.asset_admin_burned() {
            msg!("RotateInsuranceOperator: asset_admin burn is final; rotate-back is disabled");
            return Err(StakeError::Unauthorized.into());
        }
        (pool.slab, pool.percolator_program, pool.is_v5_risk_mode())
    };
    // M-2 (security review 2026-10-14): a v5 pool forgets its seed record below, so the pool
    // account must be writable (checked before any CPI).
    if v5_pool {
        validate_account_writable(pool_pda)?;
    }

    if pool_slab != slab.key.to_bytes() {
        return Err(StakeError::InvalidPda.into());
    }
    if pool_percolator != percolator_program.key.to_bytes() {
        return Err(StakeError::InvalidPercolatorProgram.into());
    }
    // authfreeze-d5d3ee7: asset 0's insurance keys are birth-frozen (Toly `Market.insuranceAuth`). Refuse
    // before any CPI with a clear code; the wrapper enforces the same rule (its Custom 138).
    refuse_if_insurance_auth_frozen(slab, percolator_program, "RotateInsuranceOperator")?;

    let (expected_vault_auth, vault_auth_bump) =
        state::derive_vault_authority(program_id, pool_pda.key);
    if *vault_auth.key != expected_vault_auth {
        return Err(StakeError::InvalidPda.into());
    }

    let vault_auth_seeds: &[&[u8]] = &[b"vault_auth", pool_pda.key.as_ref(), &[vault_auth_bump]];
    cpi::cpi_rotate_insurance_operator(
        percolator_program,
        vault_auth, // current operator (the PDA), signed via invoke_signed
        new_target, // new operator (admin-specified), co-signs the outer tx
        slab,       // market
        vault_auth_seeds,
    )?;

    if v5_pool {
        let mut pool_data = pool_pda.try_borrow_mut_data()?;
        let pool = pool_from_data_mut(&mut pool_data[..])?;
        pool.clear_creator_seed();
        msg!("close-out: creator seed record cleared (custody rotated back to the creator; re-bind to record a new seed)");
    }
    msg!("RotateInsuranceOperator: insurance_operator rotated off vault_auth PDA to new target");
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 20: RotateInsuranceAuthority — admin-gated escape from the bind
// ═══════════════════════════════════════════════════════════════

/// Admin-gated rotation of the market's `insurance_authority` OFF our `vault_auth`
/// PDA to an admin-specified `new_target`. CPIs UpdateAuthority(INSURANCE,
/// new_target) with the PDA signing as the CURRENT authority (invoke_signed) and
/// `new_target` co-signing the outer tx as the NEW authority. The escape from the
/// otherwise-permanent bind (a stake redeploy must rotate to the admin wallet from
/// the old program before decommissioning, then re-bind from the new program).
/// Only succeeds before BurnAssetAdmin has completed and while the PDA is the
/// current authority; otherwise stake or the wrapper rejects with Unauthorized.
fn process_rotate_insurance_authority(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let vault_auth = next_account_info(accounts_iter)?;
    let new_target = next_account_info(accounts_iter)?;
    let slab = next_account_info(accounts_iter)?;
    let percolator_program = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    // The wrapper requires the NEW authority to co-sign; surface a clear error
    // here rather than an opaque CPI failure if it didn't sign.
    if !new_target.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;

    let (pool_slab, pool_percolator, v5_pool) = {
        let pool_data = pool_pda.try_borrow_data()?;
        let pool = pool_from_data(&pool_data[..])?;
        if pool.is_initialized != 1 {
            return Err(StakeError::NotInitialized.into());
        }
        if !pool.validate_discriminator() {
            return Err(StakeError::InvalidAccount.into());
        }
        validate_pool_version(pool)?;
    // v5 (Phase 4 item 6): not on a FIRST_LOSS pool.
    if pool.is_first_loss() {
        return Err(StakeError::NotSupportedOnFirstLoss.into());
    }
        // Admin-gated: only the pool admin may rotate the insurance authority.
        if pool.admin != admin.key.to_bytes() {
            return Err(StakeError::Unauthorized.into());
        }
        if pool.asset_admin_burned() {
            msg!("RotateInsuranceAuthority: asset_admin burn is final; rotate-back is disabled");
            return Err(StakeError::Unauthorized.into());
        }
        (pool.slab, pool.percolator_program, pool.is_v5_risk_mode())
    };
    // M-2 (security review 2026-10-14): a v5 pool forgets its seed record below, so the pool
    // account must be writable (checked before any CPI).
    if v5_pool {
        validate_account_writable(pool_pda)?;
    }

    if pool_slab != slab.key.to_bytes() {
        return Err(StakeError::InvalidPda.into());
    }
    if pool_percolator != percolator_program.key.to_bytes() {
        return Err(StakeError::InvalidPercolatorProgram.into());
    }
    // authfreeze-d5d3ee7: asset 0's insurance keys are birth-frozen (Toly `Market.insuranceAuth`). Refuse
    // before any CPI with a clear code; the wrapper enforces the same rule (its Custom 138).
    refuse_if_insurance_auth_frozen(slab, percolator_program, "RotateInsuranceAuthority")?;

    // Derive + verify the vault_auth PDA (the CURRENT authority we sign as).
    let (expected_vault_auth, vault_auth_bump) =
        state::derive_vault_authority(program_id, pool_pda.key);
    if *vault_auth.key != expected_vault_auth {
        return Err(StakeError::InvalidPda.into());
    }

    let vault_auth_seeds: &[&[u8]] = &[b"vault_auth", pool_pda.key.as_ref(), &[vault_auth_bump]];
    cpi::cpi_rotate_insurance_authority(
        percolator_program,
        vault_auth, // current authority (the PDA), signed via invoke_signed
        new_target, // new authority (admin-specified), co-signs the outer tx
        slab,       // market
        vault_auth_seeds,
    )?;

    if v5_pool {
        let mut pool_data = pool_pda.try_borrow_mut_data()?;
        let pool = pool_from_data_mut(&mut pool_data[..])?;
        pool.clear_creator_seed();
        msg!("close-out: creator seed record cleared (custody rotated back to the creator; re-bind to record a new seed)");
    }
    msg!("RotateInsuranceAuthority: insurance_authority rotated off vault_auth PDA to new target");
    Ok(())
}

// ============================================================================
// N7: MINIMUM_LIQUIDITY dead-share lock (CONSOLIDATED-PLAN §2.2)
// ============================================================================

/// Applies the `state::MINIMUM_LIQUIDITY` dead-share lock at the genesis deposit of
/// a (sub-)pool: the first deposit into an empty pool, or on a tranche pool the
/// first deposit into the empty junior (`DepositJunior`, keyed on
/// `junior_total_lp`) or senior (`Deposit`, keyed on `senior_total_lp`) sub-pool
/// (NEW-1, 2026-10-09). The first parameter is that (sub-)pool's supply before
/// this deposit. The original text below describes the whole-pool case. Shared by `process_deposit` (senior/global bootstrap) and
/// `process_deposit_junior` (junior bootstrap) — both mutate the SAME
/// `pool.total_lp_supply` counter, so whichever instruction is called FIRST on a
/// freshly-initialized pool is the genesis deposit, regardless of which entry
/// point it comes through.
///
/// `total_lp_supply_before` MUST be read BEFORE the caller applies this
/// deposit's own `total_lp_supply` increment. `lp_to_mint` is the FULL LP
/// amount computed by the pro-rata/bootstrap math (at genesis this comes from
/// the `total_lp_supply == 0 && total_pool_value == 0` branch of
/// `calc_lp_for_deposit`, so `lp_to_mint == deposit_amount` exactly). The
/// caller must still add the FULL `lp_to_mint` to `pool.total_lp_supply`
/// unchanged — only the amount actually SPL-minted to the depositor's ATA is
/// reduced here. The `MINIMUM_LIQUIDITY` difference is never minted to any
/// account, so it becomes permanently unredeemable "dead" supply (the
/// Uniswap-V2-style anti-inflation floor — see the constant's doc comment).
///
/// Returns `DepositBelowMinimumLiquidity` if the genesis deposit is too small
/// to carve out the dead-share floor (rather than silently underflowing or
/// minting 0 real LP while still transferring in collateral).
fn apply_minimum_liquidity_lock(
    total_lp_supply_before: u64,
    lp_to_mint: u64,
) -> Result<u64, ProgramError> {
    if total_lp_supply_before != 0 {
        // Not the pool's genesis deposit — mint the full computed amount, as before.
        return Ok(lp_to_mint);
    }
    let mint_amount = lp_to_mint
        .checked_sub(state::MINIMUM_LIQUIDITY)
        .ok_or(StakeError::DepositBelowMinimumLiquidity)?;
    // Reject an exact-equal genesis deposit too: it would carve the dead-share
    // floor out fully and mint 0 real LP to the depositor while still
    // transferring their collateral in — same S-4 class of bug as ZeroSharesMinted.
    if mint_amount == 0 {
        return Err(StakeError::DepositBelowMinimumLiquidity.into());
    }
    Ok(mint_amount)
}

// ============================================================================
// PERC-272: LP Vault — Fee Accrual & Trading Pool Init
// ============================================================================

// ═══════════════════════════════════════════════════════════════
// v5 helpers (Phase 4 item 6): the wrapper's insurance-unit ledger
// ═══════════════════════════════════════════════════════════════

/// v5: refresh the market's `InsuranceUnitsV20` (CPI wrapper tag 116, which creates it on
/// first use) and read it. Binds every account to the pool (market = `pool.slab`, wrapper =
/// `pool.percolator_program`, ledger = the PDA under that wrapper and owned by it) and
/// requires the snapshot to be from THIS slot, so the deployed value can never be priced on
/// a stale reading. `payer` must be a signer (it pays the ledger's rent on first use).
fn v5_read_units<'a>(
    pool: &state::StakePool,
    payer: &AccountInfo<'a>,
    market: &AccountInfo<'a>,
    ins_units: &AccountInfo<'a>,
    percolator_program: &AccountInfo<'a>,
    system_program: &AccountInfo<'a>,
) -> Result<state::WrapperInsUnits, ProgramError> {
    if market.key.to_bytes() != pool.slab
        || percolator_program.key.to_bytes() != pool.percolator_program
        || market.owner.to_bytes() != pool.percolator_program
    {
        return Err(StakeError::InvalidAccount.into());
    }
    if *system_program.key != solana_program::system_program::id() {
        return Err(StakeError::InvalidAccount.into());
    }
    let (expected, _) = state::derive_wrapper_ins_units(percolator_program.key, market.key);
    if *ins_units.key != expected {
        return Err(StakeError::InsuranceUnitsInvalid.into());
    }
    cpi::cpi_refresh_ins_units(percolator_program, payer, market, ins_units, system_program)?;
    if ins_units.owner != percolator_program.key {
        return Err(StakeError::InsuranceUnitsInvalid.into());
    }
    let u = state::read_wrapper_ins_units(&ins_units.try_borrow_data()?, &pool.slab)
        .ok_or(StakeError::InsuranceUnitsInvalid)?;
    if u.snap_slot != Clock::get()?.slot {
        return Err(StakeError::InsuranceUnitsInvalid.into());
    }
    Ok(u)
}

/// GH#309 port (#313 gate condition 3): read the unit ledger of a CloseSlab TOMBSTONE without a
/// refresh (the wrapper cannot refresh a closed market; the ledger survives CloseSlab, and its
/// `creator_paid_to_stake` is final once the market is terminal). Same checks as tag 29 on a
/// tombstone: the PDA under `pool.percolator_program` for `pool.slab`, owned by the wrapper, and
/// the pinned layout bound to this market. An UNCREATED ledger is accepted only when no staker
/// principal was ever flushed (`total_flushed == 0`: never unitised) and gives `None`, the seed
/// cap, as tag 29 uses. The caller must already have proved `pool.slab` is the tombstone.
fn v5_read_units_closed(
    pool: &state::StakePool,
    ins_units: &AccountInfo<'_>,
) -> Result<Option<state::WrapperInsUnits>, ProgramError> {
    let wrapper = Pubkey::new_from_array(pool.percolator_program);
    let (expected, _) = state::derive_wrapper_ins_units(&wrapper, &pool.slab_pubkey());
    if *ins_units.key != expected {
        return Err(StakeError::InsuranceUnitsInvalid.into());
    }
    if *ins_units.owner == wrapper {
        let u = state::read_wrapper_ins_units(&ins_units.try_borrow_data()?, &pool.slab)
            .ok_or(StakeError::InsuranceUnitsInvalid)?;
        return Ok(Some(u));
    }
    if ins_units.data_is_empty() && pool.total_flushed == 0 {
        return Ok(None);
    }
    Err(StakeError::InsuranceUnitsInvalid.into())
}

/// S-1: re-read the wrapper's unit ledger after a sync CPI (same account checks as
/// `v5_read_units`: owner = the pool's wrapper, layout, market, class invariant).
fn v5_units_after_cpi(
    pool: &state::StakePool,
    ins_units: &AccountInfo<'_>,
    percolator_program: &AccountInfo<'_>,
) -> Result<state::WrapperInsUnits, ProgramError> {
    if ins_units.owner != percolator_program.key {
        return Err(StakeError::InsuranceUnitsInvalid.into());
    }
    state::read_wrapper_ins_units(&ins_units.try_borrow_data()?, &pool.slab)
        .ok_or_else(|| StakeError::InsuranceUnitsInvalid.into())
}

/// SPL amount of an initialized token account.
fn token_balance(ai: &AccountInfo) -> Result<u64, ProgramError> {
    if *ai.owner != crate::spl_token::id() {
        return Err(ProgramError::IllegalOwner);
    }
    let data = ai.try_borrow_data()?;
    let acct = crate::spl_token::state::Account::unpack(&data)?;
    if acct.state != crate::spl_token::state::AccountState::Initialized {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(acct.amount)
}

/// #136 pre-accrue guard — shared by EVERY path that prices against pool balances
/// (`process_deposit`, `process_withdraw`, `process_deposit_junior`). Crystallizes any
/// pending fee-accruing-mode surplus into share price BEFORE pricing, so LP cannot be
/// minted/redeemed at the stale pre-accrual price and capture fees earned before joining.
///
/// MUST be called AFTER the caller has verified `pool.vault == vault.key` and BEFORE the
/// caller's user<->vault transfer, so the balance read reflects only the fee surplus and
/// NOT the operation's own collateral. Idempotent (a second call folds zero surplus).
/// Centralized so the pricing paths cannot drift — this guard was previously
/// inline-duplicated and the junior path was the one that was missed (see #146).
///
/// 2026-07-19 (plan amendment, THIRD EDIT): widened from `pool_mode == 1` to
/// `pool_mode <= 1` and renamed from `pre_accrue_mode1` — the old name became a
/// lie the moment mode-0 pools started accruing fees (Task 11's first two
/// edits: `total_pool_value()` now folds in `total_fees_earned` for mode 0
/// too, and the permissionless `AccrueFees` instruction accepts
/// `pool_mode <= 1`). Leaving THIS guard mode-1-only armed a front-running/
/// dilution vector: with a pending, un-accrued vault surplus sitting in a
/// mode-0 pool, a depositor could mint LP priced against the STALE
/// `total_pool_value()` (this guard was a no-op for them), then
/// permissionlessly self-call `AccrueFees` in the same transaction — the
/// surplus then distributes pro-rata over the POST-deposit LP supply,
/// handing the depositor a slice of fees that accrued before they staked
/// and diluting every pre-existing LP holder. Widening the predicate closes
/// it: deposit/withdraw pricing for mode 0 now crystallizes the surplus
/// FIRST, exactly as it always has for mode 1. The body's logic below is
/// UNCHANGED — only the predicate and this function's name differ.
///
/// #290: a mode-0 pool books only surplus the wrapper can account for (see
/// `accrue_fees_inner`), which needs the pool's wrapper market account (`slab`).
/// `require_slab` is true on the paths that MINT LP (Deposit, DepositJunior): minting
/// at a price that has not yet absorbed pending wrapper-paid fees is exactly the #136
/// JIT capture, so those paths refuse to run without it. Withdraw passes false and
/// skips the accrual when the slab is absent. Redeeming at the not-yet-accrued price
/// can only under-pay the withdrawer, never over-pay them, so it is not an attack.
fn pre_accrue_fee_modes(
    pool: &mut state::StakePool,
    vault: &AccountInfo,
    slab: Option<&AccountInfo>,
    require_slab: bool,
) -> ProgramResult {
    if pool.pool_mode <= 1 {
        let wrapper_paid = if pool.pool_mode == 0 {
            match slab {
                Some(slab_ai) => Some(wrapper_fee_payouts(pool, slab_ai)?),
                None if require_slab => {
                    msg!(
                        "#290: mode-0 pool requires the wrapper market (slab) account to price LP"
                    );
                    return Err(ProgramError::NotEnoughAccountKeys);
                }
                None => return Ok(()),
            }
        } else {
            None
        };
        if *vault.owner != crate::spl_token::id() {
            return Err(ProgramError::IllegalOwner);
        }
        let current_balance = {
            let vault_data = vault.try_borrow_data()?;
            let acct = crate::spl_token::state::Account::unpack(&vault_data)?;
            // N-8: reject non-Initialized vault (Uninitialized or Frozen). Our
            // Account::unpack does not error on these states; an explicit check here
            // ensures fee accounting only runs against a live, transferable token account.
            if acct.state != crate::spl_token::state::AccountState::Initialized {
                return Err(ProgramError::InvalidAccountData);
            }
            acct.amount
        };
        accrue_fees_inner(pool, current_balance, wrapper_paid)?;
    }
    Ok(())
}

/// D8 / stake #318 (M-3), MARK-TO-CLOSE: the close-out growth pending for the LP holders that
/// `total_pool_value()` does not yet contain, so a deposit can be priced at `pool value + growth`.
///
/// Closes the JIT capture: tag 29 books the growth pro rata to whoever holds LP when the market
/// closes, so a deposit priced at booked value one slot before a predictable resolve took
/// `D / (D + LP)` of it. Priced with the growth, the same deposit buys exactly the LP its
/// collateral is worth after the booking. Withdraw stays at booked value (the asymmetry is
/// fail-safe: a depositor priced with growth that never arrives only loses).
///
/// It is the `stakers` part of the SAME split tag 29 makes (`math::pending_closeout_growth` over
/// `math::closeout_split`), over what the close-out will see:
/// * `unbooked`: pool vault balance above booked value;
/// * FEE_ONLY (and a FIRST_LOSS market whose unit ledger is still empty): the insurance
///   authority's withdrawable capacity read from the wrapper market, the same lower bound the
///   bind measured the seed with (`math::creator_seed_at_bind`);
/// * unitised FIRST_LOSS: the value of the creator-class units at the free (exit) reading; the
///   stake class is already in the pool value as deployed units.
///
/// `0` (the legacy price) when no growth is priceable: mode-1 pools, legacy risk mode, a pool
/// whose custody bind recorded no seed (it does not hold the market's insurance), or a pool with
/// no LP yet (the genesis deposit has nobody to dilute and mints 1:1).
/// `slab` must already be verified as `pool.slab` by `pre_accrue_fee_modes`.
fn pending_closeout_growth_for_deposit(
    pool: &state::StakePool,
    vault: &AccountInfo,
    slab: Option<&AccountInfo>,
    units: Option<&state::WrapperInsUnits>,
) -> Result<u64, ProgramError> {
    if pool.pool_mode != 0
        || !pool.is_v5_risk_mode()
        || !pool.creator_seed_recorded()
        || pool.total_lp_supply == 0
    {
        return Ok(0);
    }
    let slab = slab.ok_or(ProgramError::NotEnoughAccountKeys)?;
    if slab.key.to_bytes() != pool.slab || slab.owner.to_bytes() != pool.percolator_program {
        return Err(StakeError::InvalidAccount.into());
    }
    let capacity = || -> Result<u64, ProgramError> {
        let b = state::read_wrapper_bind_insurance(&slab.try_borrow_data()?)
            .ok_or(StakeError::UnsupportedWrapperLayout)?;
        Ok(crate::math::creator_seed_at_bind(
            b.insurance,
            b.vault,
            b.credit_reserved,
            b.asset0_budget_remaining,
            0,
        ))
    };
    let (creator_class_pending, released) = match units {
        Some(u) if u.units_total != 0 => {
            let creator_val =
                crate::math::deployed_value(u.units_creator, u.units_total, u.snap_free)
                    .ok_or(StakeError::Overflow)?;
            let paid = u64::try_from(u.creator_paid_to_stake).map_err(|_| StakeError::Overflow)?;
            (
                creator_val,
                Some(paid.checked_add(creator_val).ok_or(StakeError::Overflow)?),
            )
        }
        _ => (capacity()?, None),
    };
    let unbooked =
        token_balance(vault)?.saturating_sub(pool.total_pool_value().ok_or(StakeError::Overflow)?);
    Ok(crate::math::pending_closeout_growth(
        unbooked,
        creator_class_pending,
        pool.creator_seed_atoms(),
        pool.creator_total_forwarded_atoms(),
        released,
    ))
}

/// GH#311 (close-out line): before a Withdraw prices, book a TERMINAL vault surplus exactly as
/// RecoverTerminalInsurance (tag 29) would, keeping the creator's close-out share unbooked.
///
/// Wrapper tag 41 is permissionless on a Resolved market (W4-PAYOUT): anyone can pay the
/// market's insurance into `pool.vault` without a stake instruction. Before this, only tag 29 /
/// tag 30 booked that surplus, so a Withdraw landing in between priced against the unbooked
/// value and under-paid (50% in the PoC); the difference went to the remaining stakers.
///
/// Rule (`StakePool::book_terminal_surplus_excluding_creator_share`): `reserved =
/// closeout_creator_share(vault - booked, creator_class_released)` stays in the vault for tag 29
/// to forward; `vault - reserved` is booked with `book_closeout_remainder`, the same call tag 29
/// makes after its forward. So the withdrawer is priced at exactly what tag 29 would book, the
/// creator never loses its share, and a later tag 29 books nothing twice.
///
/// Gated, like tag 29, on the bound market being TERMINAL (read from the wrapper's own bytes):
/// * Resolved: books as above.
/// * Closed tombstone (GH#309 port, #313 gate condition 3): books the same way. AdminCloseSlab
///   reserved the seed cap alone (`None`), which is >= the creator's true share on a unitised
///   FIRST_LOSS market; with the units figure this books that excess to the stakers before the
///   withdrawer is priced, exactly as a tag 29 (amount 0) on the tombstone would.
/// * Live / Recovery: nothing is booked (#290: a Live-mode donation is not recovery).
/// * No slab passed on a mode-0 Withdraw: REFUSED (GH#315). This previously booked nothing,
///   reasoning that the unbooked price "can only under-pay the withdrawer" -- but that is the
///   #311 harm itself, and the shortfall accrues to the stakers who stay. FIRST_LOSS never
///   reached it because its Withdraw already requires the slab; FEE_ONLY and legacy mode-0
///   pools did, so the #313 booking did not apply to them.
/// * Unpinned layout: nothing is booked (never worse than before).
///
/// `creator_class_released`: FIRST_LOSS = the wrapper's `creator_paid_to_stake` from the ledger
/// the Withdraw has just refreshed and checked (`v5_read_units`: PDA, owner, market, fresh
/// snap_slot; on a tombstone `v5_read_units_closed`: PDA, owner, market, no refresh), exactly
/// the figure tag 29 reads; otherwise `None`, as tag 29 uses.
///
/// The caller must have verified `pool.vault == vault.key`, and must call this after
/// `pre_accrue_fee_modes` (tag-87 fees first, as tag 29 does) and before its own transfer.
fn book_terminal_surplus_before_pricing(
    pool: &mut state::StakePool,
    vault: &AccountInfo,
    slab: Option<&AccountInfo>,
    creator_class_released: Option<u64>,
) -> ProgramResult {
    if pool.pool_mode != 0 {
        return Ok(());
    }
    // GH#315: a mode-0 Withdraw may not opt out of correct pricing by passing fewer
    // accounts. This used to `return Ok(())`, on the stated grounds that redeeming at
    // the unbooked price "can only under-pay the withdrawer, never over-pay" -- but
    // under-paying the withdrawer IS the #311 harm, and the shortfall accrues to the
    // stakers who stay. FIRST_LOSS never reached it (its Withdraw already requires the
    // slab on the way to `v5_read_units`), so the #313 booking silently did not apply
    // to FEE_ONLY or legacy mode-0 pools, which `BindInsuranceAuthority` permits as a
    // market's insurance authority and which can therefore receive a direct tag-41
    // terminal payout.
    //
    // Fails closed rather than skipping. Safe for every live caller: SDK 8.0.0's
    // `withdrawAccounts` appends the slab when supplied, and the app supplies it
    // (`useStakeWithdrawByPool.ts`, `slab: poolSlab`); FIRST_LOSS already errors
    // without it.
    let Some(slab) = slab else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if slab.key.to_bytes() != pool.slab || slab.owner.to_bytes() != pool.percolator_program {
        return Err(StakeError::InvalidAccount.into());
    }
    match state::read_wrapper_terminal(&slab.try_borrow_data()?) {
        state::WrapperTerminal::Resolved | state::WrapperTerminal::Closed => {}
        state::WrapperTerminal::NotTerminal | state::WrapperTerminal::UnknownLayout => {
            return Ok(())
        }
    }
    let balance = token_balance(vault)?;
    let (reserved, to_returned, to_fees) =
        pool.book_terminal_surplus_excluding_creator_share(balance, creator_class_released)?;
    if to_returned > 0 || to_fees > 0 {
        msg!(
            "Withdraw: terminal surplus booked before pricing: returned {} + fees {}; {} left for the creator's close-out share",
            to_returned,
            to_fees,
            reserved
        );
    }
    Ok(())
}

/// Crystallize any un-accrued vault surplus into pool share price. Shared by the
/// permissionless `AccrueFees` instruction AND the deposit/withdraw pre-accrue guard
/// (#136) so every pricing path applies byte-identical accounting.
///
/// `current_balance` MUST be the verified vault token-account balance read BEFORE any
/// deposit transfer in the calling instruction — otherwise the deposit's own collateral
/// would be mis-credited as fees. The caller must have already confirmed the vault key +
/// SPL-Token ownership. Mutates only `pool`. No-op when there is no surplus or no LP
/// holders, preserving the first-depositor bootstrap / anti-brick guard.
///
/// #290 — FEE ATTRIBUTION (mode 0). `wrapper_paid` is the wrapper market's cumulative
/// tag-87 payout counter (`insurance_reserve_withdrawn_atoms`, see
/// `state::read_wrapper_insurance_reserve_withdrawn`), required for mode 0 and ignored
/// for mode 1. A mode-0 pool books
///
///   fee_delta = min(vault surplus, wrapper_paid - mode0_fees_attributed)
///
/// and advances `mode0_fees_attributed` by the same amount. Before this, ANY surplus
/// was booked, so a dominant LP could donate X straight into the vault, crank the
/// permissionless AccrueFees, and inflate the share price at a cost of only
/// `(MINIMUM_LIQUIDITY + 1) x price`, independent of pool size: a deposit DoS
/// (`ZeroSharesMinted`), rounding-dust capture, and a corrupted fee ledger on the
/// insurance backstop. A donation advances no wrapper counter, so it is now
/// never booked: it stays in the vault as unpriced surplus. Only the donor loses it,
/// and it cannot move the share price.
///
/// Migration: pools created before #290 carry a stale vault snapshot in the cursor
/// bytes and an unset `fee_attribution_armed` flag. The first attributed accrual arms
/// the cursor at `wrapper_paid - min(surplus, wrapper_paid)`. That accrual therefore
/// books what the legacy code would have booked, capped at the wrapper's lifetime
/// payouts, and every later accrual is strictly attributed. For a pool created after
/// this change, `wrapper_paid` is 0 until the first real tag-87 payout (tag 87 needs a
/// bound, initialized pool), so arming it credits nothing.
///
/// GH#322: only a FIRST_LOSS pool attributes `wrapper_paid` (tag 87 pays no other pool). A
/// FEE_ONLY mode-0 pool attributes 0, because the wrapper's CloseSlab re-book can advance the
/// counter for it without a transfer.
///
/// Mode-1 (trading) pools are not paid by tag 87. Their accrual is unchanged: any
/// surplus is booked, as accepted in #274.
fn accrue_fees_inner(
    pool: &mut state::StakePool,
    current_balance: u64,
    wrapper_paid: Option<u128>,
) -> ProgramResult {
    // total_pool_value() = deposited - withdrawn - flushed + returned + fees_earned
    // — the authoritative expected balance; any excess is un-accrued vault surplus.
    let pool_value = pool.total_pool_value().ok_or(StakeError::Overflow)?;
    let surplus = current_balance.saturating_sub(pool_value);

    let fee_delta = if pool.pool_mode == 0 {
        let paid = wrapper_paid.ok_or(StakeError::InvalidAccount)?;
        // GH#322: tag 87 pays mode-0 FIRST_LOSS pools only (the wrapper's `owed_staker_leg`). For
        // any other pool the counter moves only through CloseSlab's orphaned-leg re-book
        // (W-S1), which advances it with NO transfer, so none of it is this pool's money.
        let paid = if pool.is_first_loss() { paid } else { 0 };
        let (cursor, attributable) = crate::math::mode0_attributable_fees(
            surplus,
            paid,
            pool.mode0_fees_attributed,
            pool.fee_attribution_armed(),
        )
        .ok_or(StakeError::Overflow)?;
        pool.mode0_fees_attributed = cursor;
        pool.set_fee_attribution_armed(true);
        if surplus > attributable {
            msg!(
                "AccrueFees: {} of vault surplus is not attributable to wrapper fee payouts; not booked (#290)",
                surplus - attributable
            );
        }
        attributable
    } else {
        surplus
    };

    // Only accrue when there are active LP holders. Accruing at total_lp_supply == 0
    // would set total_fees_earned > 0 at zero supply, tripping calc_lp_for_deposit's
    // orphaned-value guard and permanently bricking the first deposit (an attacker can
    // donate 1 token to the vault pre-first-deposit to trigger it). For mode 0 the
    // cursor is NOT advanced either, so the payout stays bookable once LPs exist.
    //
    // F3: "active LP holders" means REAL shares above the N7 dead-share floor, not
    // `total_lp_supply > 0` (the counter includes the MINIMUM_LIQUIDITY dead shares).
    // This helper also runs as the Deposit/DepositJunior pre-accrue, so without this
    // the first real depositor into a dead-share-only pool would book every pending
    // payout to the dead shares just before minting. Here it is a silent skip, not a
    // refusal, so deposits and withdrawals are never blocked; the permissionless
    // AccrueFees instruction refuses explicitly (NoRealLpHolders) before reaching here.
    // S2 (F5, v5 FIRST_LOSS pools): fees the wrapper paid while the pool had no real staker
    // belong to nobody who staked for them. Consume them from the attribution cursor instead of
    // leaving them for the FIRST staker to book (a later depositor is not priced with them).
    // They stay as unbooked vault surplus and the counter at 472 records them (informational).
    // CLOSE-OUT RULE: they are NOT paid to the creator; at the close they are part of the
    // surplus booked to the stakers then holding LP (or recorded unclaimed with none).
    if fee_delta > 0 && pool.pool_mode == 0 && pool.is_first_loss() && !pool.has_real_lp_holders() {
        pool.mode0_fees_attributed = pool
            .mode0_fees_attributed
            .checked_add(fee_delta)
            .ok_or(StakeError::Overflow)?;
        let owed = pool
            .s2_backlog_owed_atoms()
            .checked_add(fee_delta)
            .ok_or(StakeError::Overflow)?;
        pool.set_s2_backlog_owed_atoms(owed);
        msg!("AccrueFees: {} pre-stake fee backlog consumed unbooked (S2)", fee_delta);
        return Ok(());
    }
    if fee_delta > 0 && pool.has_real_lp_holders() {
        if pool.pool_mode == 0 {
            pool.mode0_fees_attributed = pool
                .mode0_fees_attributed
                .checked_add(fee_delta)
                .ok_or(StakeError::Overflow)?;
        }

        // Tranche split + total_fees_earned increment (PERC-303 / M-2). Moved verbatim
        // to `StakePool::book_fee_delta` so the F-9 terminal recovery books fees the
        // same way.
        pool.book_fee_delta(fee_delta)?;

        msg!(
            "AccrueFees: accrued {} fees, total_fees_earned={}",
            fee_delta,
            pool.total_fees_earned
        );
    }
    Ok(())
}

/// #290: validate `slab_ai` as THIS pool's wrapper market and read its cumulative
/// tag-87 payout counter. The key must equal `pool.slab` and the owner must equal
/// `pool.percolator_program`, so a caller cannot substitute a forged counter.
fn wrapper_fee_payouts(
    pool: &state::StakePool,
    slab_ai: &AccountInfo,
) -> Result<u128, ProgramError> {
    if slab_ai.key.to_bytes() != pool.slab {
        msg!("#290: slab account does not match pool.slab");
        return Err(StakeError::InvalidAccount.into());
    }
    if slab_ai.owner.to_bytes() != pool.percolator_program {
        msg!("#290: slab account is not owned by pool.percolator_program");
        return Err(ProgramError::IllegalOwner);
    }
    let data = slab_ai.try_borrow_data()?;
    state::read_wrapper_insurance_reserve_withdrawn(&data).ok_or_else(|| {
        msg!("#290: slab is not a live wrapper market account");
        StakeError::InvalidAccount.into()
    })
}

/// GH#309: true iff `slab` is this pool's bound wrapper market AND that market is a
/// CloseSlab tombstone. `state::read_wrapper_terminal` fails closed, so anything that is
/// not the exact pinned tombstone (wrong magic / VERSION / kind / length) returns `false`
/// and takes the unchanged live-market path.
/// D8 maturity gate: the wrapper market's terminal slot, or `None` (gate off) when the pool has
/// no insurance custody (mode 1: tag 19 refuses it), the market is not terminal, or the slot
/// cannot be read.
/// A Resolved market is read live (and recorded once in the pool, `record_terminal_slot`); a
/// CloseSlab tombstone has lost it, so the recorded copy is used (AdminCloseSlab and the tag-29 /
/// Withdraw reads of the Resolved market record it before the tombstone exists).
/// The slab, when passed, is verified as `pool.slab` owned by `pool.percolator_program`.
fn terminal_slot_for_gate(
    pool: &mut state::StakePool,
    slab: Option<&AccountInfo>,
) -> Result<Option<u64>, ProgramError> {
    if pool.pool_mode != 0 {
        return Ok(None);
    }
    let Some(slab) = slab else {
        return Ok(pool.terminal_slot_record());
    };
    if slab.key.to_bytes() != pool.slab || slab.owner.to_bytes() != pool.percolator_program {
        return Ok(pool.terminal_slot_record());
    }
    let data = slab.try_borrow_data()?;
    match state::read_wrapper_terminal(&data) {
        state::WrapperTerminal::Resolved => {
            if let Some(t) = state::read_wrapper_resolved_slot(&data) {
                pool.record_terminal_slot(t);
                return Ok(Some(t));
            }
            Ok(pool.terminal_slot_record())
        }
        state::WrapperTerminal::Closed => Ok(pool.terminal_slot_record()),
        _ => Ok(None),
    }
}

fn slab_is_closed_tombstone(
    pool: &state::StakePool,
    slab: Option<&AccountInfo>,
) -> Result<bool, ProgramError> {
    let slab_ai = match slab {
        Some(ai) => ai,
        None => return Ok(false),
    };
    if slab_ai.key.to_bytes() != pool.slab || slab_ai.owner.to_bytes() != pool.percolator_program {
        return Ok(false);
    }
    let data = slab_ai.try_borrow_data()?;
    Ok(state::read_wrapper_terminal(&data) == state::WrapperTerminal::Closed)
}

/// Accrue trading fees from the percolator engine to the LP vault.
/// Permissionless: reads vault token account balance and updates pool state.
///
/// #255: this previously documented a snapshot-delta formula
/// (`current_vault_balance - last_vault_snapshot - net_deposits_since_last`) that was
/// never implemented. The accrual baseline is `total_pool_value()`.
///
/// Behaviour: a mode-1 pool books whatever the vault holds above `total_pool_value()`.
/// A mode-0 pool (#290) books that surplus only up to the wrapper's not-yet-booked
/// tag-87 payouts, read from the slab passed at account index 4. The offset-272 bytes
/// that held the dead `last_vault_snapshot` are now that attribution cursor
/// (`mode0_fees_attributed`), so this instruction no longer writes a vault snapshot.
fn process_accrue_fees(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let caller = next_account_info(accounts_iter)?; // signer, permissionless
    if !caller.is_signer {
        msg!("AccrueFees: caller must be a signer");
        return Err(ProgramError::MissingRequiredSignature);
    }
    let pool_ai = next_account_info(accounts_iter)?;
    let vault_ai = next_account_info(accounts_iter)?;
    let clock_ai = next_account_info(accounts_iter)?;
    // #290: wrapper market account (pool.slab) — required for mode 0, ignored for mode 1.
    let slab_ai = accounts_iter.next();

    // BUG-3: Validate pool account ownership and non-emptiness before reading it.
    // Without these guards, an attacker can pass an arbitrary account as pool_ai;
    // bytemuck::try_from_bytes_mut would reinterpret foreign data as StakePool state.
    // Also validate writability since AccrueFees modifies pool state.
    validate_account_not_empty(pool_ai)?;
    validate_account_owner(pool_ai, program_id)?;
    validate_account_writable(pool_ai)?;

    // Validate pool PDA
    let mut pool_data = pool_ai.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    // FINDING-5: Validate pool version on AccrueFees.
    validate_pool_version(pool)?;

    // BUG-3 (continued): Verify the pool PDA is correctly derived from its stored slab key.
    // Prevents a crafted pool account at a different address from being accepted.
    {
        let slab_key = pool.slab_pubkey();
        let (expected_pool, _) = state::derive_pool_pda(program_id, &slab_key);
        if *pool_ai.key != expected_pool {
            msg!("AccrueFees: pool PDA does not match derived address");
            return Err(StakeError::InvalidPda.into());
        }
    }

    // Modes 0 (insurance pool) and 1 (trading LP) both accrue fees.
    //
    // 2026-07-19 fee-collection design: mode-0 pools are the market's
    // loss-absorbing backstop and are now compensated with the insurance leg
    // of the trade-fee split, pushed in by the wrapper's
    // WithdrawInsuranceReserveToStake (tag 87). Restricting accrual to mode 1
    // left mode-0 stakers with a downside leg (FlushToInsurance) and NO upside
    // leg at all. Every real client calls InitPool (mode 0), so gating on
    // mode 1 made fee accrual unreachable in practice.
    //
    // Flush/return semantics and the junior/senior tranche math are UNCHANGED.
    if pool.pool_mode > 1 {
        msg!("AccrueFees: unknown pool mode");
        return Err(StakeError::InvalidPoolMode.into());
    }

    // F3 (fee-flow audit 2026-09-29): refuse when the only LP supply is the N7
    // MINIMUM_LIQUIDITY dead-share floor. total_lp_supply counts those dead shares,
    // so the `> 0` gate in accrue_fees_inner used to pass and book the whole surplus
    // to shares no one can ever redeem. Checked before the vault is read and before
    // any write to `pool`, so a refused call changes nothing. Any fee tokens the
    // wrapper already pushed (tag 87) stay in the vault, un-booked, and the mode-0
    // attribution cursor is not advanced, so they remain bookable once a real staker
    // exists. Mirrors the wrapper LP vault's
    // `total_lp_shares_outstanding <= LP_VAULT_MINIMUM_LIQUIDITY` refusal.
    if !pool.has_real_lp_holders() {
        msg!(
            "AccrueFees: pool has no real LP holders (total_lp_supply={}, dead floors {:?}); nothing booked (F3/R-1)",
            pool.total_lp_supply,
            pool.dead_lp()
        );
        return Err(StakeError::NoRealLpHolders.into());
    }

    // FINDING-3: Verify vault key BEFORE reading vault data.
    // Reading the vault token account before verifying the key allows an attacker to
    // pass an arbitrary token account whose balance then drives fee accounting.
    // The key check must be the first thing done with vault_ai.
    if vault_ai.key.to_bytes() != pool.vault {
        msg!("AccrueFees: vault account does not match pool.vault");
        return Err(ProgramError::InvalidAccountData);
    }
    // NEW-5: Verify vault is owned by SPL Token program before unpacking.
    if *vault_ai.owner != crate::spl_token::id() {
        msg!("AccrueFees: vault account not owned by SPL Token program");
        return Err(ProgramError::IllegalOwner);
    }

    // Read vault token account balance (key and owner already verified above)
    let vault_data = vault_ai.try_borrow_data()?;
    let vault_state = crate::spl_token::state::Account::unpack(&vault_data)?;
    // N-8: reject non-Initialized vault. Account::unpack does not error on
    // Uninitialized/Frozen; an explicit check ensures AccrueFees only runs against
    // a live token account (Frozen state is impossible today since freeze_authority=None,
    // but this guard is future-safe if Token-2022 or a refactor changes that invariant).
    if vault_state.state != crate::spl_token::state::AccountState::Initialized {
        return Err(ProgramError::InvalidAccountData);
    }
    let current_balance = vault_state.amount;

    let clock = Clock::from_account_info(clock_ai)?;

    // BUG-7: Compute the expected vault balance using total_pool_value() rather than
    // manually reconstructing it.  The manual formula
    //   pool_value = total_deposited - total_withdrawn + total_fees_earned
    // omits total_flushed and total_returned.  For trading LP pools (mode 1), flush
    // operations should not occur (guarded in FlushToInsurance), but if total_flushed
    // or total_returned are ever non-zero the stale formula produces an incorrect
    // fee_delta, potentially double-counting or missing fees.
    // total_pool_value() = deposited - withdrawn - flushed + returned + fees_earned (mode 1)
    // which is the authoritative expected balance.
    // #136: fold any un-accrued vault surplus into share price via the shared helper,
    // so this permissionless instruction and the deposit/withdraw pre-accrue guard apply
    // byte-identical accounting (snapshot-before-increment + tranche distribution).
    // #290: mode 0 books only wrapper-attributable surplus, so it needs the slab.
    let wrapper_paid = if pool.pool_mode == 0 {
        let slab_ai = slab_ai.ok_or_else(|| {
            msg!("AccrueFees: mode-0 pool requires the wrapper market (slab) account");
            ProgramError::NotEnoughAccountKeys
        })?;
        Some(wrapper_fee_payouts(pool, slab_ai)?)
    } else {
        None
    };
    accrue_fees_inner(pool, current_balance, wrapper_paid)?;

    pool.last_fee_accrual_slot = clock.slot;

    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 14: AdminSetHwmConfig — PERC-313
// ═══════════════════════════════════════════════════════════════

/// Admin sets high-water mark configuration for LP vault drain protection.
fn process_admin_set_hwm_config(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    enabled: bool,
    hwm_floor_bps: u16,
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    // BUG-4: Validate pool account ownership and non-emptiness before reading it.
    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;
    validate_account_writable(pool_pda)?; // N-4: hwm_config mutates pool state

    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    // AUDIT MED-5: validate discriminator on AdminSetHwmConfig
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    // FINDING-5: Validate pool version on AdminSetHwmConfig.
    validate_pool_version(pool)?;
    // v5 (Phase 4 item 6): not on a FIRST_LOSS pool.
    if pool.is_first_loss() {
        return Err(StakeError::NotSupportedOnFirstLoss.into());
    }
    // N-11: auth check BEFORE parameter validation. Previously validate_hwm_floor_bps
    // fired before the admin identity check, letting any signer distinguish in-range vs
    // out-of-range hwm_floor_bps values from InvalidArgument vs Unauthorized. Move the
    // validation after the auth check so only the actual admin can probe the bounds.
    if pool.admin != admin.key.to_bytes() {
        return Err(StakeError::Unauthorized.into());
    }
    if enabled {
        validate_hwm_floor_bps(hwm_floor_bps)?;
    }

    // #185: only write the floor when ENABLING. Disabling must preserve the
    // previously stored floor — writing it unconditionally let a disable call
    // (which carries hwm_floor_bps=0 and skips validate_hwm_floor_bps) clobber
    // the stored floor, so re-enabling later silently lost the prior value.
    apply_hwm_config(pool, enabled, hwm_floor_bps);

    msg!(
        "HWM config updated: enabled={}, floor_bps={}",
        enabled,
        pool.hwm_floor_bps()
    );
    Ok(())
}

/// Apply a HWM config change to `pool`.
///
/// The enabled flag always tracks `enabled`. The floor is only written when
/// enabling — disabling preserves whatever floor was previously stored so a
/// subsequent re-enable does not silently reset it to the disable call's
/// (validation-skipped) `hwm_floor_bps` argument (#185).
fn apply_hwm_config(pool: &mut StakePool, enabled: bool, hwm_floor_bps: u16) {
    pool.set_hwm_enabled(enabled);
    if enabled {
        pool.set_hwm_floor_bps(hwm_floor_bps);
    }
}

// ═══════════════════════════════════════════════════════════════
// PERC-303: Senior/Junior LP Tranches
// ═══════════════════════════════════════════════════════════════

/// Admin enables/configures senior-junior tranches on a pool.
fn process_admin_set_tranche_config(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    junior_fee_mult_bps: u16,
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_ai = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    // BUG-4: Validate pool account ownership and non-emptiness before reading it.
    validate_account_owner(pool_ai, program_id)?;
    validate_account_not_empty(pool_ai)?;
    validate_account_writable(pool_ai)?; // N-4: tranche_config mutates pool state

    let mut pool_data = pool_ai.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    // AUDIT MED-5: validate discriminator on AdminSetTrancheConfig
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    // FINDING-5: Validate pool version on AdminSetTrancheConfig.
    validate_pool_version(pool)?;
    // v5 (Phase 4 item 6): not on a FIRST_LOSS pool.
    if pool.is_first_loss() {
        return Err(StakeError::NotSupportedOnFirstLoss.into());
    }
    if pool.admin != admin.key.to_bytes() {
        return Err(StakeError::Unauthorized.into());
    }

    // Validate multiplier: minimum 10000 (1x), maximum 50000 (5x)
    if !(10_000..=50_000).contains(&junior_fee_mult_bps) {
        msg!(
            "AdminSetTrancheConfig: junior_fee_mult_bps must be 10000..50000, got {}",
            junior_fee_mult_bps
        );
        return Err(ProgramError::InvalidArgument);
    }

    // GOVERNANCE (#127): lock the multiplier once any junior LP exists.
    //
    // Junior depositors entered under the current junior_fee_mult_bps — it is the
    // economic term they accepted for taking first-loss exposure. Since
    // process_accrue_fees reads the multiplier live (see the distribute_fees call)
    // with no per-epoch snapshot, a mid-life change would either:
    //   - let the admin pump the multiplier right before AccrueFees to extract an
    //     outsized fee share into an admin-controlled junior position, or
    //   - let the admin depress the multiplier to silently cut junior yield below
    //     what depositors were promised at deposit time.
    //
    // Idempotent re-writes (same value) still succeed so admin tooling can re-apply
    // config. Once all juniors withdraw (junior_total_lp == 0), the multiplier is
    // freely configurable for the next cohort.
    //
    // NOTE: this guard was dropped in the v17 convergence (it post-dated the branch
    // point); restored here to match the audited pre-v17 behavior.
    // R-1: since NEW-1 the junior supply never returns to 0 (dead floor), so "juniors
    // exist" means REAL junior LP. A dead-only junior sub-pool takes no fee share
    // (book_fee_delta), so the multiplier is free again once every real junior is out.
    if pool.real_junior_lp() > 0 && pool.junior_fee_mult_bps() != junior_fee_mult_bps {
        msg!(
            "AdminSetTrancheConfig: junior_fee_mult_bps is locked while juniors \
             exist (current={}, requested={}, real junior LP={})",
            pool.junior_fee_mult_bps(),
            junior_fee_mult_bps,
            pool.real_junior_lp()
        );
        return Err(StakeError::Unauthorized.into());
    }

    pool.set_tranche_enabled(true);
    pool.set_junior_fee_mult_bps(junior_fee_mult_bps);

    msg!(
        "Tranche config set: enabled=true, junior_fee_mult_bps={}",
        junior_fee_mult_bps
    );
    Ok(())
}

/// Deposit into the junior tranche (FEE_ONLY pools only, so on v5 it takes no loss; see
/// `StakeInstruction::DepositJunior`).
fn process_deposit_junior(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    amount: u64,
) -> ProgramResult {
    if amount == 0 {
        return Err(StakeError::ZeroAmount.into());
    }

    let accounts_iter = &mut accounts.iter();

    let user = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let user_ata = next_account_info(accounts_iter)?;
    let vault = next_account_info(accounts_iter)?;
    let lp_mint = next_account_info(accounts_iter)?;
    let user_lp_ata = next_account_info(accounts_iter)?;
    let vault_auth = next_account_info(accounts_iter)?;
    let deposit_pda = next_account_info(accounts_iter)?;
    let token_program = next_account_info(accounts_iter)?;
    let clock_sysvar = next_account_info(accounts_iter)?;
    let system_program = next_account_info(accounts_iter)?;
    // #290: wrapper market account (pool.slab). Required for a mode-0 pool; see pre_accrue_fee_modes.
    let fee_slab = accounts_iter.next();

    if !user.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    // NEW-1: Validate pool account ownership before bytemuck reinterpretation.
    // Every other write path has this check — DepositJunior was the only gap.
    validate_account_not_empty(pool_pda)?;
    validate_account_owner(pool_pda, program_id)?;
    validate_account_writable(pool_pda)?;

    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    // FINDING-9: Validate pool version on DepositJunior, matching process_deposit.
    validate_pool_version(pool)?;
    // v5 (Phase 4 item 6): not on a FIRST_LOSS pool.
    if pool.is_first_loss() {
        return Err(StakeError::NotSupportedOnFirstLoss.into());
    }
    if !pool.tranche_enabled() {
        return Err(StakeError::TrancheNotEnabled.into());
    }
    if pool.lp_mint != lp_mint.key.to_bytes() {
        return Err(StakeError::InvalidMint.into());
    }
    if pool.vault != vault.key.to_bytes() {
        return Err(StakeError::InvalidPda.into());
    }
    if pool.market_resolved() {
        return Err(StakeError::MarketResolved.into());
    }
    // F-9: also refuse once the wrapper market itself is resolved.
    reject_deposit_into_terminal_market(pool, fee_slab)?;

    let (expected_vault_auth, _) = derive_vault_authority(program_id, pool_pda.key);
    if *vault_auth.key != expected_vault_auth {
        return Err(StakeError::InvalidAccount.into());
    }

    if pool.deposit_cap > 0 {
        // #154: enforce the cap on PRINCIPAL TVL (no accrued fees), not total_pool_value();
        // otherwise fee appreciation on a mode-1 trading pool silently locks out new deposits.
        let current_value = pool.principal_tvl().ok_or(StakeError::Overflow)?;
        let new_value = current_value
            .checked_add(amount)
            .ok_or(StakeError::Overflow)?;
        if new_value > pool.deposit_cap {
            return Err(StakeError::DepositCapExceeded.into());
        }
    }

    verify_token_program(token_program)?;

    // Verify user_ata mint matches pool collateral and is owned by user.
    // AUDIT MED-3: DepositJunior was missing mint check (present in process_deposit).
    {
        // #195: the account must be SPL-Token-program-owned before we read its raw
        // layout — otherwise a non-token account with crafted bytes could satisfy the
        // mint/owner field checks below (the SPL CPI would later revert, but fail fast).
        if *user_ata.owner != crate::spl_token::id() {
            msg!("Error: user_ata is not owned by the SPL Token program");
            return Err(StakeError::InvalidAccount.into());
        }
        let ata_data = user_ata.try_borrow_data()?;
        if ata_data.len() < crate::spl_token::state::ACCOUNT_LEN {
            return Err(StakeError::InvalidAccount.into());
        }
        let mint_bytes: &[u8; 32] = ata_data[0..32]
            .try_into()
            .map_err(|_| StakeError::InvalidAccount)?;
        if mint_bytes != &pool.collateral_mint {
            msg!("Error: user_ata mint does not match pool collateral_mint");
            return Err(StakeError::InvalidAccount.into());
        }
        let owner_bytes: &[u8; 32] = ata_data[32..64]
            .try_into()
            .map_err(|_| StakeError::InvalidAccount)?;
        if owner_bytes != user.key.as_ref() {
            msg!("Error: user_ata is not owned by the signer — delegation attack blocked");
            return Err(StakeError::Unauthorized.into());
        }
    }

    // #211: same LP-recipient-ownership gap as process_deposit — DepositJunior
    // also mints LP to user_lp_ata without checking the depositor owns it.
    validate_lp_recipient_account(user_lp_ata, &pool.lp_mint, user.key)?;

    // #136 (junior): crystallize pending trading-fee surplus into share price BEFORE pricing
    // this junior deposit (modes 0 and 1 as of the 2026-07-19 fee-collection design's THIRD
    // EDIT). process_deposit (senior/global) and process_withdraw already do this; the
    // junior path was the one that was missed — without it a junior
    // depositor mints at the stale pre-fee price and a later permissionless AccrueFees hands
    // them a (multiplier-weighted) share of fees earned before they joined (see #146). Reads
    // the vault balance before the user->vault transfer below; pool.vault + token program
    // were verified above.
    //
    // (Rebase note #150: this pre_accrue_fee_modes call (renamed 2026-07-19) is from
    // PR #148 — KEEP it. The InsuranceLossOutstanding gate below is added AFTER it, not in
    // place of it, so #148's JIT fee-snipe guard stays intact.)
    pre_accrue_fee_modes(pool, vault, fee_slab, true)?;

    // D8: a tranche pool cannot apportion pending close-out growth between its sub-pools.
    if pending_closeout_growth_for_deposit(pool, vault, fee_slab, None)? != 0 {
        return Err(StakeError::PendingCloseoutGrowth.into());
    }

    // Pause junior deposits while an insurance loss is OUTSTANDING (flushed but not
    // yet returned). effective_junior_balance() applies the pool's CURRENT net_loss
    // to the junior tranche with no baseline for when the cohort began, so a junior
    // depositing during an open claim would inherit a loss it was never exposed to
    // (deterministic theft from the depositor; see the issue), and the mirror case
    // would snipe the recovery. Both directions require a junior deposit while
    // total_flushed > total_returned — so gate exactly that. total_flushed/returned
    // move only via admin Flush/Return (mode-0), so deposits resume once insurance is
    // returned. The SENIOR path is unaffected: a senior deposit prices against the
    // current marked-down senior_balance and never perturbs effective_junior_balance.
    //
    // #161 escape (admin-free, permissionless): when the LAST junior exits a junior-absorbed
    // loss, process_withdraw realizes the forfeited loss (total_returned += L), driving
    // net_loss to 0 and lifting THIS gate — so a fully-exited junior tranche always re-opens.
    // #162 residual freeze (BY DESIGN): if a junior keeps holding, or the loss spilled past
    // junior, net_loss stays positive and the gate stays closed for a permanent loss. Safe
    // (fully backed; existing LPs withdraw freely) and deliberate — see the senior-gate note
    // above for why no auto-write-off (admin burned / resolved blocks deposits / time-box unfair).
    // M-3: use PHYSICAL net loss — exclude realized_junior_loss (bookkeeping-only settlement)
    // so paper-settled forfeitures from exited juniors don't prematurely reopen the gate.
    let physical_net_loss = pool.total_flushed.saturating_sub(
        pool.total_returned
            .saturating_sub(pool.realized_junior_loss()),
    );
    if physical_net_loss > 0 {
        msg!(
            "DepositJunior paused: physical insurance loss outstanding (flushed {} > returned {} - realized_loss {})",
            pool.total_flushed,
            pool.total_returned,
            pool.realized_junior_loss()
        );
        return Err(StakeError::InsuranceLossOutstanding.into());
    }

    // Use effective_junior_balance() so that LP pricing reflects any insurance
    // losses already absorbed by the junior tranche.  Pricing against the raw
    // junior_balance() (stale, pre-loss) would charge new depositors a higher
    // price than the sub-pool actually warrants, transferring value from incoming
    // junior depositors to existing junior LP holders.
    let junior_lp = pool.junior_total_lp();
    let junior_bal = pool.effective_junior_balance();
    let lp_to_mint = crate::math::calc_junior_lp_for_deposit(junior_lp, junior_bal, amount)
        .ok_or(StakeError::Overflow)?;
    // S-4 (junior path): same dedicated zero-share reject as process_deposit.
    if lp_to_mint == 0 {
        return Err(StakeError::ZeroSharesMinted.into());
    }

    // N7: same MINIMUM_LIQUIDITY dead-share lock as process_deposit, but keyed off the
    // JUNIOR sub-pool supply (NEW-1, v2.2 security review 2026-10-09). The junior
    // sub-pool is priced on its own (junior_balance / junior_total_lp), so it needs its
    // own dead-share floor: keying on pool.total_lp_supply locked the floor only when
    // the pool's genesis deposit happened to be junior. With a SENIOR genesis the first
    // junior could hold the whole junior supply as 1 LP, pump the junior share price
    // (donation + AccrueFees, mode 1) and collect a later junior's round-down. Since
    // junior_total_lp <= total_lp_supply, junior_total_lp == 0 also covers the
    // pool-genesis case, so the floor is locked exactly once per pool, in junior supply
    // (and total supply), never minted. Those dead shares are never burnable (Withdraw
    // burns only SPL-minted LP), so junior_total_lp can never return to 0 afterwards and
    // this lock cannot re-arm; the full-burn branch of
    // calc_junior_collateral_for_withdraw is then defence in depth only.
    let junior_lp_before = pool.junior_total_lp();
    let mint_amount = apply_minimum_liquidity_lock(junior_lp_before, lp_to_mint)?;
    if junior_lp_before == 0 {
        pool.record_floor_lock(true); // R-1: junior floor
    }

    invoke(
        &crate::spl_token::transfer(
            token_program.key,
            user_ata.key,
            vault.key,
            user.key,
            &[],
            amount,
        )?,
        &[
            user_ata.clone(),
            vault.clone(),
            user.clone(),
            token_program.clone(),
        ],
    )?;

    let (_, vault_auth_bump) = state::derive_vault_authority(program_id, pool_pda.key);
    let vault_auth_seeds: &[&[u8]] = &[b"vault_auth", pool_pda.key.as_ref(), &[vault_auth_bump]];

    invoke_signed(
        &crate::spl_token::mint_to(
            token_program.key,
            lp_mint.key,
            user_lp_ata.key,
            vault_auth.key,
            &[],
            mint_amount,
        )?,
        &[
            lp_mint.clone(),
            user_lp_ata.clone(),
            vault_auth.clone(),
            token_program.clone(),
        ],
        &[vault_auth_seeds],
    )?;

    pool.total_deposited = pool
        .total_deposited
        .checked_add(amount)
        .ok_or(StakeError::Overflow)?;
    pool.total_lp_supply = pool
        .total_lp_supply
        .checked_add(lp_to_mint)
        .ok_or(StakeError::Overflow)?;
    pool.set_junior_total_lp(
        pool.junior_total_lp()
            .checked_add(lp_to_mint)
            .ok_or(StakeError::Overflow)?,
    );
    pool.set_junior_balance(
        pool.junior_balance()
            .checked_add(amount)
            .ok_or(StakeError::Overflow)?,
    );

    let clock = Clock::from_account_info(clock_sysvar)?;

    // PERC-313: Refresh high-water mark after junior deposit (TVL increased).
    // Matches the pattern in process_deposit (lines 564-569). Without this,
    // junior deposits raise TVL without ratcheting the epoch HWM, leaving the
    // withdrawal floor calculated against a stale (lower) peak.
    if pool.hwm_enabled() {
        let current_tvl = pool.total_pool_value().ok_or(StakeError::Overflow)?;
        pool.refresh_hwm(clock.epoch, current_tvl);
    }

    let (expected_deposit_pda, deposit_bump) =
        state::derive_deposit_pda(program_id, pool_pda.key, user.key);
    if *deposit_pda.key != expected_deposit_pda {
        return Err(StakeError::InvalidPda.into());
    }

    if !deposit_pda.data_is_empty() && *deposit_pda.owner != *program_id {
        return Err(StakeError::InvalidAccount.into());
    }

    if deposit_pda.data_is_empty() {
        let deposit_seeds: &[&[u8]] = &[
            b"stake_deposit",
            pool_pda.key.as_ref(),
            user.key.as_ref(),
            &[deposit_bump],
        ];
        // Robust against deposit-PDA squatting: a griefer who pre-funds this
        // deterministic address with lamports would make a bare create_account abort
        // (AccountAlreadyInUse) and permanently brick the user's first deposit. See #163.
        create_or_adopt_pda(
            deposit_pda,
            user,
            system_program,
            program_id,
            STAKE_DEPOSIT_SIZE,
            deposit_seeds,
        )?;
    }

    let mut deposit_data = deposit_pda.try_borrow_mut_data()?;
    let deposit = deposit_from_data_mut(&mut deposit_data[..])?;

    if deposit.is_initialized != 1 {
        deposit.set_discriminator();
    } else if !deposit.validate_discriminator() {
        // #194: an already-initialized record must carry the correct StakeDeposit
        // discriminator; reject a forged account that set is_initialized without init.
        return Err(StakeError::InvalidAccount.into());
    }

    // PERC-303: Prevent mixing. If deposit PDA is NOT flagged as junior
    // and was previously used for senior deposits, reject. Check regardless
    // of lp_amount to prevent bypass via full withdrawal then re-deposit.
    if !deposit.is_junior_deposit() && deposit.is_initialized == 1 {
        return Err(StakeError::WrongTranche.into());
    }

    // BUG-9: Set the junior flag BEFORE setting is_initialized = 1 so both writes
    // are committed together in the same account data mutation.  If we set
    // is_initialized = 1 first and the transaction aborts between the two writes
    // (e.g., compute budget exceeded), the PDA would appear initialized but lack
    // the junior flag, permanently bricking it: any future DepositJunior would
    // reject it (wrong tranche) and process_deposit would also reject it (senior
    // PDA already initialized without junior flag).
    deposit.set_junior_deposit(true);
    deposit.is_initialized = 1;
    deposit.bump = deposit_bump;
    deposit.pool = pool_pda.key.to_bytes();
    deposit.user = user.key.to_bytes();
    deposit.last_deposit_slot = clock.slot;
    deposit.lp_amount = deposit
        .lp_amount
        .checked_add(lp_to_mint)
        .ok_or(StakeError::Overflow)?;

    msg!(
        "DepositJunior: {} collateral, minted {} LP tokens (junior tranche)",
        amount,
        lp_to_mint
    );
    Ok(())
}

/// Initialize a pool in trading LP vault mode (PERC-272).
/// Same mechanics as InitPool but sets pool_mode = 1.
fn process_init_trading_pool(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    cooldown_slots: u64,
    deposit_cap: u64,
) -> ProgramResult {
    // authfreeze r3 (council round 2, NEW-1 variant): a freeze-aware wrapper births asset 0's insurance keys = the
    // vault_auth of THIS pool PDA (frozen). A trading pool (mode 1) can neither Bind (17) nor recover terminal
    // insurance (tag 29 refuses mode 1), so it would strand the creator's seed behind a key nobody can use. Refuse
    // before anything is created: the pool PDA stays empty, so the wrapper's no-pool escape (tag 41 signed by
    // marketauth with the derived pool address) remains the creator's exit. Pre-freeze markets are unaffected.
    if let (Some(slab), Some(percolator_program)) = (accounts.get(1), accounts.get(7)) {
        if slab.owner == percolator_program.key
            && state::read_wrapper_insurance_auth_frozen(&slab.try_borrow_data()?) == Some(true)
        {
            msg!("InitTradingPool: market insurance authority is frozen to the insurance pool's vault_auth");
            return Err(StakeError::InsuranceAuthorityFrozen.into());
        }
    }
    // Reuse InitPool logic. A trading-LP pool never deploys into insurance (FEE_ONLY).
    process_init_pool(
        program_id,
        accounts,
        cooldown_slots,
        deposit_cap,
        V5Init {
            risk_mode: state::RISK_MODE_FEE_ONLY,
            deploy_target_bps: 0,
            liquid_buffer_bps: 0,
            hysteresis_bps: 0,
        },
    )?;

    // Now update pool_mode to 1 (trading LP)
    // AUDIT HIGH-4: Validate pool_pda ownership instead of trusting hardcoded index
    let pool_ai = &accounts[INIT_POOL_POOL_PDA_INDEX];
    validate_account_owner(pool_ai, program_id)?;
    let mut pool_data = pool_ai.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    pool.pool_mode = 1;

    msg!("InitTradingPool: pool_mode set to 1 (trading LP vault)");
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 10: ReturnInsurance — admin returns insurance funds to pool vault
// ═══════════════════════════════════════════════════════════════

fn process_return_insurance(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    amount: u64,
) -> ProgramResult {
    if amount == 0 {
        return Err(StakeError::ZeroAmount.into());
    }

    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let admin_ata = next_account_info(accounts_iter)?; // source
    let vault = next_account_info(accounts_iter)?; // destination
    let token_program = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    verify_token_program(token_program)?;
    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;
    validate_account_writable(pool_pda)?; // N-4: return_insurance mutates pool.total_returned
    validate_account_writable(vault)?; // N-4: vault is the SPL transfer destination

    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    validate_pool_version(pool)?;
    if pool.admin != admin.key.to_bytes() {
        return Err(StakeError::Unauthorized.into());
    }
    if pool.vault != vault.key.to_bytes() {
        return Err(StakeError::InvalidPda.into());
    }
    // L-1: vault owner check — matches every other vault-touching handler.
    if *vault.owner != crate::spl_token::id() {
        return Err(ProgramError::IllegalOwner);
    }

    // ReturnInsurance moves the ADMIN'S OWN wallet tokens into `pool.vault` — it is
    // not a wrapper recovery, so it is capped by the unsettled accounting shortfall
    // rather than by `wrapper_recoverable()`. It deliberately does NOT add
    // `realized_junior_loss` back: that portion was settled at the last junior's exit
    // (`total_returned += L`, no token movement), so re-adding it let `total_returned`
    // climb past `total_flushed` without bound, inflating `total_pool_value()` and
    // handing the forfeited junior capital to senior.
    let outstanding = pool.total_flushed.saturating_sub(pool.total_returned);
    if amount > outstanding {
        msg!(
            "ReturnInsurance: amount {} exceeds outstanding insurance {}",
            amount,
            outstanding
        );
        return Err(ProgramError::InvalidArgument);
    }

    // Validate admin_ata is an SPL Token account for the pool collateral mint
    // and is owned by the admin signer.
    if *admin_ata.owner != crate::spl_token::id() {
        msg!("Error: admin_ata is not owned by the SPL Token program");
        return Err(StakeError::InvalidAccount.into());
    }

    {
        let ata_data = admin_ata.try_borrow_data()?;

        if ata_data.len() < crate::spl_token::state::ACCOUNT_LEN {
            return Err(StakeError::InvalidAccount.into());
        }

        let ata_mint: &[u8; 32] = ata_data[0..32]
            .try_into()
            .map_err(|_| StakeError::InvalidAccount)?;

        if ata_mint != &pool.collateral_mint {
            msg!("Error: admin_ata mint does not match pool collateral_mint");
            return Err(StakeError::InvalidMint.into());
        }

        let owner_bytes: &[u8; 32] = ata_data[32..64]
            .try_into()
            .map_err(|_| StakeError::InvalidAccount)?;

        if owner_bytes != admin.key.as_ref() {
            msg!("Error: admin_ata is not owned by the admin signer");
            return Err(StakeError::Unauthorized.into());
        }
    }

    // SPL Token transfer: admin_ata → vault (admin signs as token owner)
    let transfer_ix = crate::spl_token::transfer(
        token_program.key,
        admin_ata.key,
        vault.key,
        admin.key,
        &[],
        amount,
    )?;
    invoke(
        &transfer_ix,
        &[admin_ata.clone(), vault.clone(), admin.clone()],
    )?;

    // Update accounting
    pool.total_returned = pool
        .total_returned
        .checked_add(amount)
        .ok_or(StakeError::Overflow)?;

    msg!(
        "ReturnInsurance: {} tokens returned to pool vault (total_returned: {})",
        amount,
        pool.total_returned
    );
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 23: RecoverFlushedInsurance — REMOVED in v5 (Phase 4 item 6)
// ═══════════════════════════════════════════════════════════════
//
// Recovery of deployed insurance is part of `SyncInsuranceDeployment` (tag 31): the
// wrapper burns stake-class units at its exit reading for every atom returned. Tag 23
// returns `DeprecatedV5`.

// ═══════════════════════════════════════════════════════════════
// 29: RecoverTerminalInsurance — F-9 terminal insurance recovery
// ═══════════════════════════════════════════════════════════════
//
// See the `StakeInstruction::RecoverTerminalInsurance` doc for the full contract.
//
// PERMISSIONLESS, SAFELY. The caller chooses only `amount` (bounded by the
// wrapper's own terminal-capacity gate) and whether to pass a stray account to
// sweep. Every token movement this instruction causes ends in `pool.vault`:
//   * the tag-41 CPI names `pool.vault` as `dest_token` (key-checked below);
//   * the sweep transfers INTO `pool.vault` only, from an account vault_auth owns.
// Booking only ever credits the pool, and only while the wrapper market is
// terminal, so no caller can move value between stakers.
//
// The ONLY outflow (CLOSE-OUT RULE, v5, 2026-10-14): the creator's seed return leaves
// `pool.vault` for a token account of `pool.admin` (the creator), never anywhere else, never
// booked staker value (`share <= surplus = vault - booked`), and never more than the seed
// recorded at bind in total (`StakePool::closeout_creator_share`).
// The caller cannot choose the recipient (key-derived from `pool.admin`) or the amounts.
/// S1: transfer `amount` atoms from `pool.vault` to the creator's token account, signed by
/// `vault_auth`. `creator` must be a writable SPL token account of the pool collateral whose
/// owner is `pool.admin` (the creator); anyone can create that account, so the recovery cannot be
/// blocked by the admin. No-op (and no checks) for `amount == 0`. Returns the atoms sent.
fn forward_to_creator<'a>(
    pool: &state::StakePool,
    vault: &AccountInfo<'a>,
    creator: &AccountInfo<'a>,
    vault_auth: &AccountInfo<'a>,
    token_program: &AccountInfo<'a>,
    vault_auth_seeds: &[&[u8]],
    amount: u64,
) -> Result<u64, ProgramError> {
    if amount == 0 {
        return Ok(0);
    }
    validate_account_writable(creator)?;
    if *creator.owner != crate::spl_token::id() {
        return Err(ProgramError::IllegalOwner);
    }
    if creator.key == vault.key {
        return Err(StakeError::InvalidAccount.into());
    }
    {
        let data = creator.try_borrow_data()?;
        if data.len() < crate::spl_token::state::ACCOUNT_LEN
            || data[0..32] != pool.collateral_mint
            || data[32..64] != pool.admin
        {
            msg!("RecoverTerminalInsurance: S1 creator account must be pool.admin's collateral account");
            return Err(StakeError::InvalidAccount.into());
        }
    }
    let before = token_balance(vault)?;
    invoke_signed(
        &crate::spl_token::transfer(
            token_program.key,
            vault.key,
            creator.key,
            vault_auth.key,
            &[],
            amount,
        )?,
        &[
            vault.clone(),
            creator.clone(),
            vault_auth.clone(),
            token_program.clone(),
        ],
        &[vault_auth_seeds],
    )?;
    if before.checked_sub(token_balance(vault)?) != Some(amount) {
        return Err(StakeError::CpiFailed.into());
    }
    Ok(amount)
}

/// CLOSE-OUT RULE terminal settlement (2026-10-14, every v5 risk mode): forward the creator's seed
/// return (`StakePool::closeout_creator_share`: at most the seed recorded at bind, less what was
/// already forwarded, and for a unitised FIRST_LOSS market at most the creator-class value the
/// wrapper has released) out of the vault surplus to the creator, and advance the forwarded
/// counter. Called AFTER the wrapper fee accrual and BEFORE the booking, so the forwarded atoms
/// are never booked to stakers and booked staker value is never touched (`share <= surplus =
/// vault - booked`). Fails with `CreatorAccountRequired` when something is owed and no creator
/// account was passed. Returns the atoms sent.
#[allow(clippy::too_many_arguments)]
fn settle_creator_surplus<'a>(
    pool: &mut state::StakePool,
    vault: &AccountInfo<'a>,
    creator: Option<&AccountInfo<'a>>,
    vault_auth: &AccountInfo<'a>,
    token_program: &AccountInfo<'a>,
    vault_auth_seeds: &[&[u8]],
    balance: u64,
    creator_class_released: Option<u64>,
) -> Result<u64, ProgramError> {
    let surplus = balance.saturating_sub(pool.total_pool_value().ok_or(StakeError::Overflow)?);
    let share = pool.closeout_creator_share(surplus, creator_class_released);
    if share == 0 {
        return Ok(0);
    }
    let creator = creator.ok_or(StakeError::CreatorAccountRequired)?;
    let sent = forward_to_creator(
        pool,
        vault,
        creator,
        vault_auth,
        token_program,
        vault_auth_seeds,
        share,
    )?;
    pool.set_creator_surplus_forwarded_atoms(
        pool.creator_surplus_forwarded_atoms()
            .checked_add(sent)
            .ok_or(StakeError::Overflow)?,
    );
    msg!(
        "RecoverTerminalInsurance: close-out forwarded {} of terminal surplus {} to pool.admin (seed {}, forwarded total {})",
        sent,
        surplus,
        pool.creator_seed_atoms(),
        pool.creator_total_forwarded_atoms()
    );
    Ok(sent)
}

fn process_recover_terminal_insurance(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    amount: u64,
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();

    let _caller = next_account_info(accounts_iter)?; // 0: permissionless caller
    let pool_pda = next_account_info(accounts_iter)?; // 1: pool PDA (writable)
    let vault = next_account_info(accounts_iter)?; // 2: pool vault (dest; writable)
    let vault_auth = next_account_info(accounts_iter)?; // 3: vault_auth PDA
    let market = next_account_info(accounts_iter)?; // 4: wrapper market (writable)
    let wrapper_vault = next_account_info(accounts_iter)?; // 5: wrapper vault (source)
    let wrapper_vault_auth = next_account_info(accounts_iter)?; // 6: wrapper vault auth
    let token_program = next_account_info(accounts_iter)?; // 7: token program
    let percolator_program = next_account_info(accounts_iter)?; // 8: wrapper program
    // v5 FIRST_LOSS: [9] the wrapper's InsuranceUnitsV20 (REQUIRED: the wrapper burns the stake
    // class at terminal), [10] the creator's token account (S1 forward; owner == pool.admin),
    // then [11] the optional stray account. Legacy pools keep [9] = stray.
    let rest: Vec<&AccountInfo> = accounts_iter.collect();

    verify_token_program(token_program)?;
    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;
    validate_account_writable(pool_pda)?;
    validate_account_writable(vault)?;

    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    validate_pool_version(pool)?;

    // The pool account must be THE pool PDA for its stored slab.
    {
        let (expected_pool, _) = state::derive_pool_pda(program_id, &pool.slab_pubkey());
        if *pool_pda.key != expected_pool {
            return Err(StakeError::InvalidPda.into());
        }
    }

    // Insurance LP pools only. Bind (tag 19) refuses mode 1, so a trading pool cannot take custody
    // of the market's insurance or record a creator seed.
    if pool.pool_mode != 0 {
        msg!("RecoverTerminalInsurance: not valid for trading LP pools (mode 1)");
        return Err(StakeError::InvalidPoolMode.into());
    }

    // Wrapper program and market must be THIS pool's.
    if pool.percolator_program != percolator_program.key.to_bytes() {
        return Err(StakeError::InvalidPercolatorProgram.into());
    }
    if pool.slab != market.key.to_bytes() {
        return Err(StakeError::InvalidPda.into());
    }
    if market.owner.to_bytes() != pool.percolator_program {
        msg!("RecoverTerminalInsurance: market is not owned by pool.percolator_program");
        return Err(ProgramError::IllegalOwner);
    }

    // DRAIN CHECK: the only destination is pool.vault, an SPL Token account.
    if pool.vault != vault.key.to_bytes() {
        return Err(StakeError::InvalidPda.into());
    }
    if *vault.owner != crate::spl_token::id() {
        return Err(ProgramError::IllegalOwner);
    }

    let (expected_vault_auth, vault_auth_bump) =
        state::derive_vault_authority(program_id, pool_pda.key);
    if *vault_auth.key != expected_vault_auth {
        return Err(StakeError::InvalidPda.into());
    }
    let vault_auth_seeds: &[&[u8]] = &[b"vault_auth", pool_pda.key.as_ref(), &[vault_auth_bump]];

    let first_loss = pool.is_first_loss();
    // Accounts after [8]:
    // * FIRST_LOSS: [9] the units ledger PDA (REQUIRED), [10] the creator's token account
    //   (REQUIRED), [11] the optional stray. S1 (2026-10-14): the ledger may be UNCREATED. The
    //   wrapper creates it (tag 116, Live only) on the first first-loss deposit or sync, so an
    //   uncreated ledger with `total_flushed == 0` means no staker ever deposited: the market was
    //   never unitised, the whole fund is the creator's seed, and the pre-units tag-41 CPI is
    //   used. (Before, this refused for ever and the seed was stranded.)
    // * FEE_ONLY: up to two optional token accounts in any order, told apart by their SPL owner
    //   field: `vault_auth` -> the stray sweep (the pre-S1 [9]); `pool.admin` -> the creator's
    //   account, needed whenever the terminal surplus belongs to the creator. afr4: plus, in any
    //   position, the wrapper's units ledger PDA when the market is unitised (anyone can run wrapper
    //   tag 116 on a Live market, after which wrapper tag 41 requires the ledger). It only selects the
    //   units-carrying CPI (`fee_only_cpi_units`); FEE_ONLY's close-out split stays the seed alone.
    //   Before, a unitised FEE_ONLY market could leave only through a third party's UNSIGNED tag 41,
    //   which wrapper #819 round 4 refuses (the module key must sign).
    let mut fee_only_cpi_units: Option<&AccountInfo> = None;
    let (v5_units, creator, stray) = if first_loss {
        let units = *rest.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
        let creator = *rest.get(1).ok_or(ProgramError::NotEnoughAccountKeys)?;
        let (expected, _) = state::derive_wrapper_ins_units(percolator_program.key, market.key);
        if *units.key != expected {
            return Err(StakeError::InsuranceUnitsInvalid.into());
        }
        let unitised = if units.owner == percolator_program.key {
            true
        } else if units.data_is_empty() && pool.total_flushed == 0 {
            false
        } else {
            return Err(StakeError::InsuranceUnitsInvalid.into());
        };
        (unitised.then_some(units), Some(creator), rest.get(2).copied())
    } else {
        let mut creator: Option<&AccountInfo> = None;
        let mut stray: Option<&AccountInfo> = None;
        let (expected_units, _) = state::derive_wrapper_ins_units(percolator_program.key, market.key);
        for ai in rest.iter().take(3).copied() {
            if *ai.key == expected_units && fee_only_cpi_units.is_none() {
                // The wrapper's own ledger (owner = this pool's wrapper). An uncreated PDA is simply not
                // needed (the wrapper only asks for it once tag 116 created it), so it is ignored.
                if ai.owner == percolator_program.key {
                    fee_only_cpi_units = Some(ai);
                } else if !ai.data_is_empty() {
                    return Err(StakeError::InsuranceUnitsInvalid.into());
                }
                continue;
            }
            if *ai.owner != crate::spl_token::id() {
                return Err(ProgramError::IllegalOwner);
            }
            let token_owner: [u8; 32] = {
                let data = ai.try_borrow_data()?;
                if data.len() < crate::spl_token::state::ACCOUNT_LEN {
                    return Err(StakeError::InvalidAccount.into());
                }
                data[32..64].try_into().map_err(|_| StakeError::InvalidAccount)?
            };
            if token_owner == vault_auth.key.to_bytes() && stray.is_none() {
                stray = Some(ai);
            } else if token_owner == pool.admin && creator.is_none() {
                creator = Some(ai);
            } else {
                msg!("RecoverTerminalInsurance: account is neither a vault_auth stray nor pool.admin's");
                return Err(StakeError::InvalidAccount.into());
            }
        }
        (None, creator, stray)
    };

    // TERMINAL GATE. Booking a raw vault surplus is only safe once the market can
    // no longer take deposits or flushes (see `StakePool::book_terminal_recovery`).
    let terminal = state::read_wrapper_terminal(&market.try_borrow_data()?);
    if terminal == state::WrapperTerminal::UnknownLayout {
        msg!("RecoverTerminalInsurance: wrapper market is not the pinned layout (VERSION 19)");
        return Err(StakeError::UnsupportedWrapperLayout.into());
    }
    if terminal == state::WrapperTerminal::NotTerminal {
        msg!("RecoverTerminalInsurance: wrapper market is not Resolved or closed");
        return Err(StakeError::MarketNotTerminal.into());
    }

    // D8: record the terminal slot for the maturity gate while the market is still readable.
    terminal_slot_for_gate(pool, Some(market))?;

    let read_vault_balance = |ai: &AccountInfo| -> Result<u64, ProgramError> {
        let data = ai.try_borrow_data()?;
        let acct = crate::spl_token::state::Account::unpack(&data)?;
        if acct.state != crate::spl_token::state::AccountState::Initialized {
            return Err(ProgramError::InvalidAccountData);
        }
        Ok(acct.amount)
    };

    let mut moved: u64 = 0;

    // (2) Wrapper tag 41. The wrapper enforces its own gates (Resolved, zero
    // portfolios, zero c_tot, amount <= this authority's terminal capacity).
    if amount > 0 {
        if terminal != state::WrapperTerminal::Resolved {
            msg!("RecoverTerminalInsurance: a closed market has nothing to withdraw; pass amount = 0");
            return Err(StakeError::MarketNotTerminal.into());
        }
        let before = read_vault_balance(vault)?;
        if let Some(units) = v5_units.or(fee_only_cpi_units) {
            cpi::cpi_withdraw_insurance_terminal_v5(
                percolator_program,
                vault_auth,
                market,
                vault, // dest_token = pool.vault (drain-checked above)
                wrapper_vault,
                wrapper_vault_auth,
                token_program,
                units,
                amount,
                vault_auth_seeds,
            )?;
        } else {
            cpi::cpi_withdraw_insurance_terminal(
                percolator_program,
                vault_auth,
                market,
                vault, // dest_token = pool.vault (drain-checked above)
                wrapper_vault,
                wrapper_vault_auth,
                token_program,
                amount,
                vault_auth_seeds,
            )?;
        }
        let after = read_vault_balance(vault)?;
        // CONSERVATION: the pool receives exactly what the wrapper released.
        if !crate::math::terminal_cpi_delta_ok(before, after, amount) {
            msg!(
                "RecoverTerminalInsurance: pool vault moved {} -> {}, expected +{}",
                before,
                after,
                amount
            );
            return Err(StakeError::CpiFailed.into());
        }
        moved = moved.checked_add(amount).ok_or(StakeError::Overflow)?;
    }

    // (3) Optional sweep of a stray vault_auth-owned token account into pool.vault.
    if let Some(stray) = stray {
        if stray.key == vault.key {
            return Err(StakeError::InvalidAccount.into());
        }
        validate_account_writable(stray)?;
        if *stray.owner != crate::spl_token::id() {
            return Err(ProgramError::IllegalOwner);
        }
        let stray_amount = {
            let data = stray.try_borrow_data()?;
            if data.len() < crate::spl_token::state::ACCOUNT_LEN {
                return Err(StakeError::InvalidAccount.into());
            }
            if data[0..32] != pool.collateral_mint {
                return Err(StakeError::InvalidMint.into());
            }
            if data[32..64] != vault_auth.key.to_bytes() {
                msg!("RecoverTerminalInsurance: stray account is not owned by vault_auth");
                return Err(StakeError::InvalidAccount.into());
            }
            let acct = crate::spl_token::state::Account::unpack(&data)?;
            if acct.state != crate::spl_token::state::AccountState::Initialized {
                return Err(ProgramError::InvalidAccountData);
            }
            acct.amount
        };
        if stray_amount > 0 {
            let before = read_vault_balance(vault)?;
            invoke_signed(
                &crate::spl_token::transfer(
                    token_program.key,
                    stray.key,
                    vault.key,
                    vault_auth.key,
                    &[],
                    stray_amount,
                )?,
                &[
                    stray.clone(),
                    vault.clone(),
                    vault_auth.clone(),
                    token_program.clone(),
                ],
                &[vault_auth_seeds],
            )?;
            let after = read_vault_balance(vault)?;
            if !crate::math::terminal_cpi_delta_ok(before, after, stray_amount) {
                return Err(StakeError::CpiFailed.into());
            }
            moved = moved
                .checked_add(stray_amount)
                .ok_or(StakeError::Overflow)?;
        }
    }

    // (4) Book. First the wrapper-attributable tag-87 fees through the normal
    // AccrueFees path (so the #290 cursor stays consistent), then the close-out split.
    // CLOSE-OUT RULE (2026-10-14): the creator-class value the wrapper paid into this vault
    // (`creator_paid_to_stake_atoms`, unitised FIRST_LOSS markets) is no longer forwarded in
    // full: it only CAPS the creator's seed return (what is left of the seed after the pro-rata
    // losses the unit ledger charged to the creator class); the growth above the seed is booked
    // to the stakers with the rest of the surplus.
    let creator_class_released = match v5_units {
        Some(units) => {
            let u = state::read_wrapper_ins_units(&units.try_borrow_data()?, &pool.slab)
                .ok_or(StakeError::InsuranceUnitsInvalid)?;
            Some(u64::try_from(u.creator_paid_to_stake).map_err(|_| StakeError::Overflow)?)
        }
        None => None,
    };

    let balance = read_vault_balance(vault)?;
    let fees_before = pool.total_fees_earned;
    if terminal == state::WrapperTerminal::Resolved {
        let paid = wrapper_fee_payouts(pool, market)?;
        accrue_fees_inner(pool, balance, Some(paid))?;
    }
    let attributed = pool
        .total_fees_earned
        .checked_sub(fees_before)
        .ok_or(StakeError::Overflow)?;

    // CLOSE-OUT RULE (2026-10-14, every v5 risk mode): the creator gets back the seed recorded at
    // bind if intact, else what is left of it, never more:
    // `min(surplus, min(seed, creator class released) - forwarded)`. Everything else is booked
    // to the stakers (pro rata by LP share); with no real staker it stays unbooked in the vault,
    // recorded as unclaimed. Forwarded BEFORE the rest is booked.
    let surplus_forwarded = settle_creator_surplus(
        pool,
        vault,
        creator,
        vault_auth,
        token_program,
        vault_auth_seeds,
        balance,
        creator_class_released,
    )?;

    let balance = read_vault_balance(vault)?;
    let (to_returned, to_fees) = pool.book_closeout_remainder(balance)?;

    // (5) The market is over for this pool: no more deposits or flushes.
    pool.set_market_resolved(true);

    if moved == 0
        && attributed == 0
        && to_returned == 0
        && to_fees == 0
        && surplus_forwarded == 0
    {
        msg!("RecoverTerminalInsurance: nothing withdrawn, swept or booked");
        return Err(StakeError::NothingToRecover.into());
    }

    msg!(
        "RecoverTerminalInsurance: moved {} into pool vault; creator {} (seed {}, forwarded total {}); booked returned {} + fees {} (+{} tag-87 attributed); unclaimed {}; total_returned {}, total_fees_earned {}",
        moved,
        surplus_forwarded,
        pool.creator_seed_atoms(),
        pool.creator_total_forwarded_atoms(),
        to_returned,
        to_fees,
        attributed,
        pool.terminal_unclaimed_atoms(),
        pool.total_returned,
        pool.total_fees_earned
    );
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 30: AdminCloseSlab — F-9: CloseSlab proxy (marketauth = pool PDA)
// ═══════════════════════════════════════════════════════════════
//
// `InitPool` rotates `cfg.marketauth` to the pool PDA, and wrapper CloseSlab
// (tag 13) requires the marketauth as signer AND as the owner of `dest_token`. So
// no key could ever retire a stake-owned market; this proxy is the only path.
//
// AUTHORITY: `pool.admin`, like AdminResolveMarket (tag 24). CloseSlab is
// irreversible and burns unbudgeted residue, so its timing stays the admin's call.
// Token safety does not depend on the admin: the sweep lands in a pool-PDA-owned
// account and this instruction moves it into `pool.vault` and books it for stakers.
// The rent refund that the wrapper pays to the pool PDA is forwarded to the admin
// signer (who funded the slab), so the pool PDA's lamports end where they started.
fn process_admin_close_slab(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?; // 0: [signer, writable] pool.admin
    let pool_pda = next_account_info(accounts_iter)?; // 1: [writable] pool PDA (marketauth)
    let market = next_account_info(accounts_iter)?; // 2: [writable] wrapper market
    let wrapper_vault = next_account_info(accounts_iter)?; // 3: [writable] wrapper vault
    let wrapper_vault_auth = next_account_info(accounts_iter)?; // 4: wrapper vault authority
    let pool_dest = next_account_info(accounts_iter)?; // 5: [writable] pool-PDA-owned token acct
    let token_program = next_account_info(accounts_iter)?; // 6: token program
    let mint = next_account_info(accounts_iter)?; // 7: [writable] collateral mint
    let vault = next_account_info(accounts_iter)?; // 8: [writable] pool vault
    let percolator_program = next_account_info(accounts_iter)?; // 9: wrapper program

    verify_token_program(token_program)?;
    let pool_bump =
        validate_group_a_proxy(program_id, admin, pool_pda, market, percolator_program)?;
    validate_account_writable(admin)?;
    validate_account_writable(pool_pda)?;
    validate_account_writable(vault)?;
    validate_account_writable(pool_dest)?;

    let (pool_vault, collateral_mint) = {
        let data = pool_pda.try_borrow_data()?;
        let pool = pool_from_data(&data[..])?;
        let (expected_pool, _) = state::derive_pool_pda(program_id, &pool.slab_pubkey());
        if *pool_pda.key != expected_pool {
            return Err(StakeError::InvalidPda.into());
        }
        (pool.vault, pool.collateral_mint)
    };
    if market.owner.to_bytes() != percolator_program.key.to_bytes() {
        return Err(ProgramError::IllegalOwner);
    }
    if pool_vault != vault.key.to_bytes() || *vault.owner != crate::spl_token::id() {
        return Err(StakeError::InvalidPda.into());
    }
    if collateral_mint != mint.key.to_bytes() {
        return Err(StakeError::InvalidMint.into());
    }
    // The CloseSlab destination: an initialized token account of the pool mint,
    // owned by the POOL PDA (the marketauth), and never pool.vault itself.
    if pool_dest.key == vault.key || *pool_dest.owner != crate::spl_token::id() {
        return Err(StakeError::InvalidAccount.into());
    }
    {
        let data = pool_dest.try_borrow_data()?;
        if data.len() < crate::spl_token::state::ACCOUNT_LEN
            || data[0..32] != collateral_mint
            || data[32..64] != pool_pda.key.to_bytes()
        {
            msg!(
                "AdminCloseSlab: account 5 must be a pool-mint token account owned by the pool PDA"
            );
            return Err(StakeError::InvalidAccount.into());
        }
    }
    let terminal = state::read_wrapper_terminal(&market.try_borrow_data()?);
    if terminal == state::WrapperTerminal::UnknownLayout {
        msg!("AdminCloseSlab: wrapper market is not the pinned layout (VERSION 19)");
        return Err(StakeError::UnsupportedWrapperLayout.into());
    }
    if terminal != state::WrapperTerminal::Resolved {
        msg!("AdminCloseSlab: the wrapper market must be Resolved");
        return Err(StakeError::MarketNotTerminal.into());
    }

    // S1 (2026-10-14): book any wrapper fee payout (tag 87) that reached the vault since the
    // last accrual NOW, while the market is still readable: after the close the payout counter
    // is gone, and an unbooked payout would be indistinguishable from the creator-owned surplus
    // the post-close settlement forwards to the creator.
    {
        let balance = token_balance(vault)?;
        let mut pool_data = pool_pda.try_borrow_mut_data()?;
        let pool = pool_from_data_mut(&mut pool_data[..])?;
        if pool.pool_mode == 0 {
            let paid = wrapper_fee_payouts(pool, market)?;
            accrue_fees_inner(pool, balance, Some(paid))?;
        }
        // D8: the CloseSlab tombstone erases the market's resolved_slot; keep the copy the
        // maturity gate needs (the market is Resolved and readable right here).
        terminal_slot_for_gate(pool, Some(market))?;
    }

    // CPI. No borrow of the pool account is held: the pool PDA is a CPI account
    // (the signer and the rent-refund destination).
    let lamports_before = pool_pda.lamports();
    let pool_seeds: &[&[u8]] = &[b"stake_pool", market.key.as_ref(), &[pool_bump]];
    cpi::cpi_close_slab(
        percolator_program,
        pool_pda,
        market,
        wrapper_vault,
        wrapper_vault_auth,
        pool_dest,
        token_program,
        mint,
        // 10..: the wrapper CloseSlab aux-PDA tail (prog #816), forwarded as-is.
        accounts.get(10..).unwrap_or(&[]),
        pool_seeds,
    )?;

    // Forward the rent refund to the admin (includes the aux-PDA rent CloseSlab pays the pool PDA) (the pool PDA is ours, so we may debit it).
    let refund = pool_pda
        .lamports()
        .checked_sub(lamports_before)
        .ok_or(StakeError::Overflow)?;
    if refund > 0 {
        **pool_pda.try_borrow_mut_lamports()? -= refund;
        **admin.try_borrow_mut_lamports()? = admin
            .lamports()
            .checked_add(refund)
            .ok_or(StakeError::Overflow)?;
    }

    // Sweep whatever CloseSlab paid into pool_dest into pool.vault.
    let swept = {
        let data = pool_dest.try_borrow_data()?;
        crate::spl_token::state::Account::unpack(&data)?.amount
    };
    if swept > 0 {
        invoke_signed(
            &crate::spl_token::transfer(
                token_program.key,
                pool_dest.key,
                vault.key,
                pool_pda.key,
                &[],
                swept,
            )?,
            &[
                pool_dest.clone(),
                vault.clone(),
                pool_pda.clone(),
                token_program.clone(),
            ],
            &[pool_seeds],
        )?;
    }

    let closed =
        state::read_wrapper_terminal(&market.try_borrow_data()?) == state::WrapperTerminal::Closed;
    let balance = {
        let data = vault.try_borrow_data()?;
        crate::spl_token::state::Account::unpack(&data)?.amount
    };
    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;
    // The market is Resolved (checked above) or now Closed: both terminal, so a
    // surplus in pool.vault may be booked (see `book_terminal_recovery`).
    // CLOSE-OUT RULE: reserve the creator's seed return (not booked; forwarded by the next
    // RecoverTerminalInsurance). No units account here, so the reservation uses the seed cap
    // alone (`None`): it is >= the creator's true share (the unitised FIRST_LOSS cap is lower or
    // equal), so the booking below can never take the creator's atoms; any excess is booked to
    // the stakers by that next call.
    // Same booking as a terminal Withdraw (GH#311), with the seed cap alone (`None`).
    let (reserved, to_returned, to_fees) =
        pool.book_terminal_surplus_excluding_creator_share(balance, None)?;
    pool.set_market_resolved(true);
    msg!(
        "AdminCloseSlab: closed={} swept {} into pool vault; booked returned {} + fees {}; {} reserved for the creator's seed return; unclaimed {}; refunded {} lamports to admin",
        closed,
        swept,
        to_returned,
        to_fees,
        reserved,
        pool.terminal_unclaimed_atoms(),
        refund
    );
    Ok(())
}

/// F-9: refuse a mode-0 deposit when the bound wrapper market is TERMINAL.
///
/// `RecoverTerminalInsurance` books a resolved market's insurance budget into the
/// pool as a windfall. Without this gate anyone could deposit after the wrapper
/// resolved and before that recovery ran, and take a pro-rata cut of stakers' budget
/// at no risk (the market can no longer flush). The pool-local `market_resolved`
/// flag cannot close this, because a permissionless stale resolve never sets it.
/// So the wrapper's own mode is read.
///
/// Only checks a slab that IS this pool's market (key and owner). A missing or
/// mismatched slab is left to `pre_accrue_fee_modes`, which already rejects it
/// on a mode-0 pool.
fn reject_deposit_into_terminal_market(
    pool: &state::StakePool,
    fee_slab: Option<&AccountInfo>,
) -> ProgramResult {
    if pool.pool_mode != 0 {
        return Ok(());
    }
    if let Some(slab) = fee_slab {
        if slab.key.to_bytes() == pool.slab && slab.owner.to_bytes() == pool.percolator_program {
            let terminal = state::read_wrapper_terminal(&slab.try_borrow_data()?);
            if terminal == state::WrapperTerminal::UnknownLayout {
                msg!("Deposit refused: the bound wrapper market is not the pinned layout (F-9)");
                return Err(StakeError::UnsupportedWrapperLayout.into());
            }
            if terminal != state::WrapperTerminal::NotTerminal {
                msg!("Deposit refused: the bound wrapper market is resolved (F-9)");
                return Err(StakeError::MarketResolved.into());
            }
        }
    }
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 18: SetMarketResolved — admin marks pool as resolved
// ═══════════════════════════════════════════════════════════════

fn process_set_market_resolved(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    validate_account_owner(pool_pda, program_id)?;
    // #184: mirror the #177/#183 fix — reject empty/undersized pool accounts
    // before bytemuck reinterprets the data (a too-short slice would panic).
    validate_account_not_empty(pool_pda)?;
    // #210: require the pool account be writable before mutating it, matching
    // every other state-mutating handler.
    validate_account_writable(pool_pda)?;

    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;

    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    validate_pool_version(pool)?;
    if pool.admin != admin.key.to_bytes() {
        return Err(StakeError::Unauthorized.into());
    }

    if pool.market_resolved() {
        msg!("Market already resolved");
        return Err(StakeError::MarketResolved.into());
    }

    // H-1 (security review, RE-REVIEW FIX): reject unless every flushed token has
    // actually been recovered FROM THE WRAPPER (total_flushed <= total_recovered_
    // from_wrapper). `AdminResolveMarket` (tag 24) is the instruction that actually
    // flips the wrapper to a non-Live mode and carries the PRIMARY enforcement of
    // this invariant (see its doc comment for the full rationale: post-resolution,
    // wrapper tag 57 WithdrawInsuranceAsset — the only CPI RecoverFlushedInsurance
    // has — permanently rejects with EngineLockActive, stranding any outstanding
    // flush). This local bookkeeping flag is gated identically so a pool can never
    // be marked resolved here while recovery is outstanding, regardless of call
    // order relative to AdminResolveMarket.
    //
    // NOTE: this gate deliberately does NOT use `total_flushed - total_returned`.
    // `total_returned` is also incremented by `process_return_insurance` (admin's
    // own wallet tokens into pool.vault — no wrapper CPI) and the #161
    // last-junior-exit phantom write-off (zero token movement). An admin could
    // satisfy a `total_returned`-based gate via `ReturnInsurance` alone while
    // leaving the actual flushed capital permanently stranded in the wrapper.
    // `total_recovered_from_wrapper` is bumped ONLY inside
    // `process_recover_flushed_insurance`, after its wrapper CPI succeeds, so it
    // is the correct measure of "insurance actually pulled back from the wrapper".
    // Threshold is net of `realized_junior_loss`: that capital was forfeited by the
    // exiting junior and is deliberately left in the wrapper, so requiring it back
    // would make this gate unsatisfiable. See `StakePool::wrapper_recoverable`.
    // v5: a FIRST_LOSS pool's deployed units stay withdrawable after resolution (wrapper
    // tag 41 pays the stake class through RecoverTerminalInsurance): nothing is stranded.
    if !pool.is_first_loss() && !pool.wrapper_fully_recovered() {
        msg!(
            "SetMarketResolved: {} tokens flushed-but-not-recovered-from-wrapper — call RecoverFlushedInsurance first",
            pool.wrapper_recoverable()
        );
        return Err(StakeError::InsuranceLossOutstanding.into());
    }

    pool.set_market_resolved(true);

    msg!("SetMarketResolved: pool marked as resolved, deposits blocked");
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 24: AdminResolveMarket — CPI proxy for wrapper tag 19 ResolveMarket
// ═══════════════════════════════════════════════════════════════
// C-1 fix (security review BLOCKER): InitPool rotates cfg.marketauth to this
// pool's PDA (see cpi::cpi_update_authority / process_init_pool), so only a
// CPI signed by that PDA can ever call the wrapper's ResolveMarket. Without
// this proxy every stake-initialized market would be permanently stuck in
// Live mode. See instruction.rs's AdminResolveMarket doc comment for the full
// rationale and the H-1 gate this enforces, and cpi::cpi_resolve_market for
// the byte-for-byte wire proof against the deployed wrapper.
//
// Accounts:
//   0. `[signer]` Admin (must equal pool.admin)
//   1. `[]` Pool PDA (the marketauth; signs the CPI via invoke_signed)
//   2. `[writable]` Slab / market account (wrapper-owned)
//   3. `[]` Percolator program

fn process_admin_resolve_market(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let slab = next_account_info(accounts_iter)?;
    let percolator_program = next_account_info(accounts_iter)?;

    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;

    // Read pool (immutable — no stake-side state is mutated by this
    // instruction; SetMarketResolved is still the separate, explicit local
    // bookkeeping step) and copy out what we need so the borrow is released
    // before the CPI, which needs to clone pool_pda's AccountInfo.
    let pool_bump = {
        let pool_data = pool_pda.try_borrow_data()?;
        let pool = pool_from_data(&pool_data[..])?;
        if pool.is_initialized != 1 {
            return Err(StakeError::NotInitialized.into());
        }
        if !pool.validate_discriminator() {
            return Err(StakeError::InvalidAccount.into());
        }
        validate_pool_version(pool)?;
        // Admin-gated: only the pool admin may trigger resolution.
        if pool.admin != admin.key.to_bytes() {
            return Err(StakeError::Unauthorized.into());
        }
        if pool.slab != slab.key.to_bytes() {
            return Err(StakeError::InvalidPda.into());
        }
        if pool.percolator_program != percolator_program.key.to_bytes() {
            return Err(StakeError::InvalidPercolatorProgram.into());
        }
        // H-1 (RE-REVIEW FIX): block resolution unless every flushed token has
        // actually been recovered FROM THE WRAPPER. See the doc comment above and
        // on instruction.rs::AdminResolveMarket for the full rationale
        // (post-resolution, wrapper tag 57 WithdrawInsuranceAsset permanently
        // rejects with EngineLockActive, stranding any outstanding flush with no
        // recovery path).
        //
        // Gated on `total_flushed <= total_recovered_from_wrapper`, NOT
        // `total_flushed - total_returned`: `total_returned` is also incremented
        // by `process_return_insurance` (admin's own wallet -> pool.vault, no
        // wrapper CPI) and the #161 last-junior-exit phantom write-off (zero
        // token movement), either of which would let an admin satisfy a
        // total_returned-based gate WITHOUT recovering the flushed capital from
        // the wrapper. `total_recovered_from_wrapper` is bumped only inside
        // `process_recover_flushed_insurance`, after its wrapper CPI succeeds.
        // Net of `realized_junior_loss` for the same reason as the SetMarketResolved
        // gate above — see `StakePool::wrapper_recoverable`.
        // v5: a FIRST_LOSS pool's deployed units stay withdrawable after resolution (wrapper
        // tag 41 pays the stake class through RecoverTerminalInsurance): nothing is stranded.
        if !pool.is_first_loss() && !pool.wrapper_fully_recovered() {
            msg!(
                "AdminResolveMarket: {} tokens flushed-but-not-recovered-from-wrapper — call RecoverFlushedInsurance first",
                pool.wrapper_recoverable()
            );
            return Err(StakeError::InsuranceLossOutstanding.into());
        }
        pool.bump
    };

    let pool_seeds: &[&[u8]] = &[b"stake_pool", slab.key.as_ref(), &[pool_bump]];
    cpi::cpi_resolve_market(percolator_program, pool_pda, slab, pool_seeds)?;

    msg!("AdminResolveMarket: wrapper market resolved via pool PDA CPI");
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 25/26/27/28: TASK 13 CPI proxies for setters stranded by staking
// ═══════════════════════════════════════════════════════════════
// `InitPool` rotates `cfg.marketauth` to the pool PDA and
// `BindInsuranceAuthority` rotates asset 0's `insurance_authority` to the
// `vault_auth` PDA. Both are irreversible in practice, and a PDA cannot sign a
// top-level transaction, so the wrapper setters gated on those two fields
// become reachable ONLY through the proxies below.
//
// The two helpers here exist so the four proxies cannot drift from each other
// or from `process_admin_resolve_market`, whose checks they reproduce exactly
// (minus that instruction's resolve-specific H-1 insurance gate, which has no
// meaning for a fee-policy setter — nothing is stranded by changing a fee).
//
// AUTHORITY MODEL — `pool.admin` for all four, matching `AdminResolveMarket`
// and `BindInsuranceAuthority`. This is the conservative choice and it is worth
// being explicit about what it does and does not mean: tags 51/55 set the fee
// policy that determines LP and staker revenue, so "the pool admin decides" and
// "the stakers decide" are genuinely different answers. This program has no
// governance primitive of any kind — no vote, no quorum, no timelock — so
// "stakers decide" is not implementable here without inventing one, which is
// out of scope for a proxy task and would be a far larger change than the
// proxies themselves. `pool.admin` also strictly matches the pre-stake status
// quo: before `InitPool`/`BindInsuranceAuthority`, the market creator held
// `marketauth` and `insurance_authority` and could set these same values
// unilaterally. These proxies restore that capability to the same human; they
// do not grant anyone new power over the market. See the report for the
// residual concern (an admin can retune the LP/insurance split under staked
// depositors, which a timelock would mitigate).

/// Shared validation for the GROUP A (marketauth-gated) proxies: reproduces
/// `process_admin_resolve_market`'s account and pool checks and returns the
/// pool bump needed to sign as `cfg.marketauth`.
fn validate_group_a_proxy(
    program_id: &Pubkey,
    admin: &AccountInfo,
    pool_pda: &AccountInfo,
    slab: &AccountInfo,
    percolator_program: &AccountInfo,
) -> Result<u8, ProgramError> {
    if !admin.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }

    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;

    let pool_data = pool_pda.try_borrow_data()?;
    let pool = pool_from_data(&pool_data[..])?;
    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    validate_pool_version(pool)?;
    // Admin-gated: only the pool admin may drive the pool's market authority.
    if pool.admin != admin.key.to_bytes() {
        return Err(StakeError::Unauthorized.into());
    }
    // Bind the CPI to the pool's OWN recorded market and wrapper program, so a
    // caller cannot point a validly-signed proxy at a different market.
    if pool.slab != slab.key.to_bytes() {
        return Err(StakeError::InvalidPda.into());
    }
    if pool.percolator_program != percolator_program.key.to_bytes() {
        return Err(StakeError::InvalidPercolatorProgram.into());
    }
    Ok(pool.bump)
}

/// Shared validation for the GROUP B (`insurance_authority`-gated) proxies.
/// Same pool checks as Group A, but additionally derives and verifies the
/// `vault_auth` PDA — the authority `BindInsuranceAuthority` installs — and
/// returns ITS bump. Mirrors `process_bind_insurance_authority` /
/// `process_recover_flushed_insurance`, the existing vault_auth-signing paths.
fn validate_group_b_proxy(
    program_id: &Pubkey,
    admin: &AccountInfo,
    pool_pda: &AccountInfo,
    vault_auth: &AccountInfo,
    slab: &AccountInfo,
    percolator_program: &AccountInfo,
) -> Result<u8, ProgramError> {
    // Identical pool/admin/slab/program checks as Group A; the returned pool
    // bump is not used here because this group signs as vault_auth instead.
    let _pool_bump = validate_group_a_proxy(program_id, admin, pool_pda, slab, percolator_program)?;

    let (expected_vault_auth, vault_auth_bump) =
        state::derive_vault_authority(program_id, pool_pda.key);
    if *vault_auth.key != expected_vault_auth {
        return Err(StakeError::InvalidPda.into());
    }
    Ok(vault_auth_bump)
}

// ── 25: AdminUpdateFeeSplit -> wrapper tag 86 (marketauth, pool PDA signs) ──
//
// Accounts:
//   0. `[signer]` Admin (must equal pool.admin)
//   1. `[]` Pool PDA (the marketauth; signs the CPI via invoke_signed)
//   2. `[writable]` Slab / market account (wrapper-owned)
//   3. `[]` Percolator program
//
// Share validation is the WRAPPER's (`policy_v16::validate_fee_split`), not
// duplicated here — see the cpi.rs doc block.
fn process_admin_update_fee_split(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    creator_share_bps: u16,
    lp_share_bps: u16,
    insurance_share_bps: u16,
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let slab = next_account_info(accounts_iter)?;
    let percolator_program = next_account_info(accounts_iter)?;

    let pool_bump = validate_group_a_proxy(program_id, admin, pool_pda, slab, percolator_program)?;

    let pool_seeds: &[&[u8]] = &[b"stake_pool", slab.key.as_ref(), &[pool_bump]];
    cpi::cpi_update_fee_split(
        percolator_program,
        pool_pda,
        slab,
        creator_share_bps,
        lp_share_bps,
        insurance_share_bps,
        pool_seeds,
    )?;

    msg!("AdminUpdateFeeSplit: wrapper fee split updated via pool PDA CPI");
    Ok(())
}

// ── 26: AdminUpdateMaintenanceFeePerSlot -> wrapper tag 88 (marketauth) ──
//
// Accounts: identical to tag 25 above.
//
// The payload is a u128 (see instruction.rs / cpi.rs); the wrapper enforces
// `<= MAX_PROTOCOL_FEE_ABS`, not duplicated here.
fn process_admin_update_maintenance_fee_per_slot(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    maintenance_fee_per_slot: u128,
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let slab = next_account_info(accounts_iter)?;
    let percolator_program = next_account_info(accounts_iter)?;

    let pool_bump = validate_group_a_proxy(program_id, admin, pool_pda, slab, percolator_program)?;

    let pool_seeds: &[&[u8]] = &[b"stake_pool", slab.key.as_ref(), &[pool_bump]];
    cpi::cpi_update_maintenance_fee_per_slot(
        percolator_program,
        pool_pda,
        slab,
        maintenance_fee_per_slot,
        pool_seeds,
    )?;

    msg!("AdminUpdateMaintenanceFeePerSlot: wrapper maintenance fee updated via pool PDA CPI");
    Ok(())
}

// ── 27: AdminUpdateBackingFeePolicy -> wrapper tag 51 (insurance_authority) ──
//
// THE FEE-SPLIT UNBLOCKER: wrapper tag 51 is the setter for
// `backing_trade_fee_bps`. Once `BindInsuranceAuthority` moves asset 0's
// `insurance_authority` to `vault_auth`, this CPI is the only way to reach it.
//
// Accounts:
//   0. `[signer]` Admin (must equal pool.admin)
//   1. `[]` Pool PDA (used to derive + verify vault_auth; NOT a signer here)
//   2. `[]` Vault authority PDA (the insurance_authority; signs via invoke_signed)
//   3. `[writable]` Slab / market account (wrapper-owned)
//   4. `[]` Percolator program
fn process_admin_update_backing_fee_policy(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    domain: u16,
    fee_bps: u16,
    insurance_share_bps: u16,
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let vault_auth = next_account_info(accounts_iter)?;
    let slab = next_account_info(accounts_iter)?;
    let percolator_program = next_account_info(accounts_iter)?;

    let vault_auth_bump = validate_group_b_proxy(
        program_id,
        admin,
        pool_pda,
        vault_auth,
        slab,
        percolator_program,
    )?;

    let vault_auth_seeds: &[&[u8]] = &[b"vault_auth", pool_pda.key.as_ref(), &[vault_auth_bump]];
    cpi::cpi_update_backing_fee_policy(
        percolator_program,
        vault_auth,
        slab,
        domain,
        fee_bps,
        insurance_share_bps,
        vault_auth_seeds,
    )?;

    msg!("AdminUpdateBackingFeePolicy: wrapper backing fee policy updated via vault_auth PDA CPI");
    Ok(())
}

// ── 28: AdminUpdateTradeFeePolicy -> wrapper tag 55 (MARKETAUTH, pool PDA signs) ──
//
// GH#286: wrapper #455 ("gate UpdateTradeFeePolicy on marketauth, like every other
// market-wide setter") changed tag 55 to require `cfg.marketauth`. This proxy signed
// as `vault_auth`, which is the per-asset insurance authority — so after #455 every
// call returned Unauthorized (Custom(8)), and percolator-stake's CI went red without
// anyone touching this repo.
//
// #455 is right: the trade fee is a market-wide policy, so it belongs behind
// marketauth. `InitPool` irreversibly rotates `cfg.marketauth` to THIS pool's PDA,
// so the pool PDA is the marketauth and is the correct signer. That makes tag 28 a
// GROUP A proxy (marketauth-gated, pool PDA signs) rather than Group B, joining
// tags 25 and 26.
//
// THE ACCOUNT LAYOUT IS DELIBERATELY UNCHANGED — still five accounts, with
// `vault_auth` at index 2. Dropping it would be an ABI break on a deployed program
// for no functional gain, and every existing caller and test already passes it. It
// is still PDA-validated below, so a caller cannot substitute an arbitrary account
// there; it simply no longer signs.
//
// Accounts:
//   0. `[signer]`   Admin (must equal pool.admin)
//   1. `[]`         Pool PDA — the marketauth; SIGNS the CPI via invoke_signed
//   2. `[]`         Vault authority PDA — validated, no longer signs (see above)
//   3. `[writable]` Slab / market account (wrapper-owned)
//   4. `[]`         Percolator program
fn process_admin_update_trade_fee_policy(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    trade_fee_base_bps: u64,
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let admin = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let vault_auth = next_account_info(accounts_iter)?;
    let slab = next_account_info(accounts_iter)?;
    let percolator_program = next_account_info(accounts_iter)?;

    // Group A checks (admin is pool.admin, pool initialised, slab matches) and the
    // POOL bump, which is what signs now.
    let pool_bump = validate_group_a_proxy(program_id, admin, pool_pda, slab, percolator_program)?;

    // Keep validating account 2 even though it no longer signs: the layout still
    // carries it, and an unvalidated account slot is an invitation.
    let (expected_vault_auth, _vault_auth_bump) =
        state::derive_vault_authority(program_id, pool_pda.key);
    if *vault_auth.key != expected_vault_auth {
        return Err(StakeError::InvalidPda.into());
    }

    let pool_seeds: &[&[u8]] = &[b"stake_pool", slab.key.as_ref(), &[pool_bump]];
    cpi::cpi_update_trade_fee_policy(
        percolator_program,
        pool_pda,
        slab,
        trade_fee_base_bps,
        pool_seeds,
    )?;

    msg!(
        "AdminUpdateTradeFeePolicy: wrapper trade fee policy updated via pool PDA CPI (marketauth)"
    );
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 31: SyncInsuranceDeployment (v5) — permissionless, replaces the admin flush
// ═══════════════════════════════════════════════════════════════
//
// Keeps the pool's deployed insurance near `pool_value * deploy_target_bps`
// (`math::sync_plan`): a PDA-signed wrapper top-up (tag 9) that never dips the vault
// below `liquid_buffer_bps` of pool value, or a PDA-signed live recovery (tag 57) of the
// excess, which the wrapper only allows on a healthy market. Both carry the wrapper's
// `InsuranceUnitsV20`, so the top-up mints STAKE-class units at the wrapper's entry price
// and the recovery burns them at its exit price; losses reach the pool only through the
// unit price, pro rata with every other unit holder.
//
// Rate-limited by `sync_cooldown_slots`. A TOP-UP additionally needs the asset admin
// burned (`BurnAssetAdmin`), so no admin key can afterwards rotate the insurance authority
// off this pool and strand the deployed units.

fn process_sync_insurance_deployment(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let caller = next_account_info(accounts_iter)?; // 0
    let pool_pda = next_account_info(accounts_iter)?; // 1
    let vault = next_account_info(accounts_iter)?; // 2
    let vault_auth = next_account_info(accounts_iter)?; // 3
    let market = next_account_info(accounts_iter)?; // 4
    let wrapper_vault = next_account_info(accounts_iter)?; // 5
    let wrapper_vault_auth = next_account_info(accounts_iter)?; // 6
    let ins_units = next_account_info(accounts_iter)?; // 7
    let token_program = next_account_info(accounts_iter)?; // 8
    let percolator_program = next_account_info(accounts_iter)?; // 9
    let system_program = next_account_info(accounts_iter)?; // 10

    if !caller.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;
    validate_account_writable(pool_pda)?;
    validate_account_writable(vault)?;
    verify_token_program(token_program)?;

    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;
    if pool.is_initialized != 1 {
        return Err(StakeError::NotInitialized.into());
    }
    if !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    validate_pool_version(pool)?;
    if !pool.is_first_loss() || pool.pool_mode != 0 {
        return Err(StakeError::InvalidPoolMode.into());
    }
    if pool.market_resolved() {
        return Err(StakeError::MarketResolved.into());
    }
    if pool.slab != market.key.to_bytes() || pool.vault != vault.key.to_bytes() {
        return Err(StakeError::InvalidPda.into());
    }
    if pool.percolator_program != percolator_program.key.to_bytes() {
        return Err(StakeError::InvalidPercolatorProgram.into());
    }
    let (expected_vault_auth, vault_auth_bump) =
        state::derive_vault_authority(program_id, pool_pda.key);
    if *vault_auth.key != expected_vault_auth {
        return Err(StakeError::InvalidPda.into());
    }
    // The wrapper vault must hold the pool's collateral (the wrapper re-checks it is the
    // market's canonical vault).
    {
        if *wrapper_vault.owner != crate::spl_token::id() {
            return Err(StakeError::InvalidAccount.into());
        }
        let wv = wrapper_vault.try_borrow_data()?;
        if wv.len() < crate::spl_token::state::ACCOUNT_LEN || wv[0..32] != pool.collateral_mint {
            return Err(StakeError::InvalidMint.into());
        }
    }

    let now = Clock::get()?.slot;
    if pool.last_sync_slot != 0
        && now < pool.last_sync_slot.saturating_add(pool.sync_cooldown_slots)
    {
        return Err(StakeError::SyncCooldownActive.into());
    }

    // Book wrapper-paid fees first so the liquid value is current.
    pre_accrue_fee_modes(pool, vault, Some(market), true)?;
    let units = v5_read_units(pool, caller, market, ins_units, percolator_program, system_program)?;
    let liquid = pool.total_pool_value().ok_or(StakeError::Overflow)?;
    let deployed = crate::math::deployed_value(units.units_stake, units.units_total, units.snap_free)
        .ok_or(StakeError::Overflow)?;
    let plan = crate::math::sync_plan(
        liquid,
        deployed,
        pool.deploy_target_bps,
        pool.liquid_buffer_bps,
        pool.hysteresis_bps,
    )
    .ok_or(StakeError::InvalidDeployConfig)?;
    let vault_auth_seeds: &[&[u8]] = &[b"vault_auth", pool_pda.key.as_ref(), &[vault_auth_bump]];
    // W-5 / W-8 / S-3 (security review 2026-10-05): a top-up mints at the ENTRY reading and a
    // recovery burns at the EXIT reading; while they differ, either moves value between unit
    // holders. Neither runs until the readings agree (the G9 receivable is repaid and no
    // reservation is open).
    if plan != crate::math::SyncAction::None && units.snap_mint != units.snap_free {
        msg!(
            "Sync: insurance readings diverged (mint {} != free {})",
            units.snap_mint,
            units.snap_free
        );
        return Err(StakeError::InsuranceReadingsDiverged.into());
    }
    match plan {
        crate::math::SyncAction::None => {
            msg!("Sync: nothing to do (liquid {}, deployed {})", liquid, deployed);
            return Err(StakeError::NothingToSync.into());
        }
        crate::math::SyncAction::TopUp(a) => {
            if !pool.asset_admin_burned() {
                return Err(StakeError::AssetAdminNotBurned.into());
            }
            let before = token_balance(vault)?;
            if a > before {
                return Err(StakeError::InsufficientVaultBalance.into());
            }
            // S-1: the wrapper must mint exactly `floor(a*U/I_mint)` (> 0) stake units.
            let expected = crate::math::expected_topup_units(a, units.units_total, units.snap_mint)
                .ok_or(StakeError::Overflow)?;
            if expected == 0 {
                return Err(StakeError::InsuranceUnitsMismatch.into());
            }
            // The wrapper resets a ledger whose fund AND receivable are empty (every unit worth 0).
            let stake_before = if units.units_total != 0 && units.snap_mint == 0 {
                0
            } else {
                units.units_stake
            };
            cpi::cpi_top_up_insurance_v5(
                percolator_program,
                vault_auth,
                market,
                vault,
                wrapper_vault,
                token_program,
                ins_units,
                a,
                vault_auth_seeds,
            )?;
            let after = token_balance(vault)?;
            if before.checked_sub(after) != Some(a) {
                return Err(StakeError::CpiFailed.into());
            }
            let minted = v5_units_after_cpi(pool, ins_units, percolator_program)?
                .units_stake
                .checked_sub(stake_before)
                .ok_or(StakeError::InsuranceUnitsMismatch)?;
            if minted != expected {
                msg!("Sync: wrapper minted {} stake units, expected {}", minted, expected);
                return Err(StakeError::InsuranceUnitsMismatch.into());
            }
            pool.total_flushed = pool.total_flushed.checked_add(a).ok_or(StakeError::Overflow)?;
            msg!("Sync: deployed {} (liquid {} -> {}, deployed {})", a, liquid, liquid - a, deployed);
        }
        crate::math::SyncAction::Recover(r) => {
            // S-1: the wrapper must burn exactly `ceil(r*U/I_free)` stake units.
            let expected = crate::math::expected_recover_burn(r, units.units_total, units.snap_free)
                .ok_or(StakeError::InsuranceUnitsMismatch)?;
            let before = token_balance(vault)?;
            cpi::cpi_withdraw_insurance_asset_v5(
                percolator_program,
                vault_auth,
                market,
                vault,
                wrapper_vault,
                wrapper_vault_auth,
                token_program,
                ins_units,
                r,
                vault_auth_seeds,
            )?;
            let after = token_balance(vault)?;
            if after.checked_sub(before) != Some(r) {
                return Err(StakeError::CpiFailed.into());
            }
            let burned = units
                .units_stake
                .checked_sub(v5_units_after_cpi(pool, ins_units, percolator_program)?.units_stake)
                .ok_or(StakeError::InsuranceUnitsMismatch)?;
            if burned != expected {
                msg!("Sync: wrapper burned {} stake units, expected {}", burned, expected);
                return Err(StakeError::InsuranceUnitsMismatch.into());
            }
            pool.total_returned = pool.total_returned.checked_add(r).ok_or(StakeError::Overflow)?;
            pool.total_recovered_from_wrapper = pool
                .total_recovered_from_wrapper
                .checked_add(r)
                .ok_or(StakeError::Overflow)?;
            msg!("Sync: recovered {} (deployed {})", r, deployed);
        }
    }
    pool.last_sync_slot = now.max(1);
    Ok(())
}

/// True iff `signer` is this program's upgrade authority, proven by its program-data
/// account (`[program_id]` under the upgradeable loader; ProgramData = enum tag 3, then the
/// slot (8), then `Option<Pubkey>` at 12..45).
fn is_upgrade_authority(program_id: &Pubkey, signer: &AccountInfo, program_data: &AccountInfo) -> bool {
    let loader = solana_program::bpf_loader_upgradeable::id();
    let (expected, _) = Pubkey::find_program_address(&[program_id.as_ref()], &loader);
    if !signer.is_signer || *program_data.key != expected || *program_data.owner != loader {
        return false;
    }
    let Ok(d) = program_data.try_borrow_data() else {
        return false;
    };
    d.len() >= 45 && d[0..4] == 3u32.to_le_bytes() && d[12] == 1 && d[13..45] == signer.key.to_bytes()
}

// ═══════════════════════════════════════════════════════════════
// 32: ProposeDeployTarget (v5) — admin lowers, protocol authority raises
// ═══════════════════════════════════════════════════════════════

/// S-6 (security review 2026-10-05): the deploy-target timelock is at least
/// `DEPLOY_TARGET_TIMELOCK_MIN_SLOTS`, independent of the creator-chosen pool cooldown.
fn deploy_target_timelock_slots(pool: &state::StakePool) -> u64 {
    pool.cooldown_slots.max(state::DEPLOY_TARGET_TIMELOCK_MIN_SLOTS)
}

fn process_propose_deploy_target(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    target_bps: u16,
) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let signer = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    let program_data = accounts_iter.next();
    if !signer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;
    validate_account_writable(pool_pda)?;
    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;
    if pool.is_initialized != 1 || !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    validate_pool_version(pool)?;
    if !pool.is_first_loss() {
        return Err(StakeError::InvalidPoolMode.into());
    }
    if target_bps > state::DEPLOY_TARGET_MAX_BPS
        || (target_bps as u32) + (pool.liquid_buffer_bps as u32) > 10_000
    {
        return Err(StakeError::InvalidDeployConfig.into());
    }
    let protocol = program_data.is_some_and(|pd| is_upgrade_authority(program_id, signer, pd));
    if target_bps >= pool.deploy_target_bps {
        // Raising staker risk: protocol authority only.
        if !protocol {
            return Err(StakeError::NotProtocolAuthority.into());
        }
    } else if !protocol && pool.admin != signer.key.to_bytes() {
        return Err(StakeError::Unauthorized.into());
    }
    // S-6: an admin proposal may not overwrite a pending PROTOCOL proposal.
    let by_protocol_idx = state::V5_RESERVED_IDX_PENDING_BY_PROTOCOL;
    if !protocol && pool.pending_target_slot != 0 && pool._v5_reserved[by_protocol_idx] != 0 {
        return Err(StakeError::NotProtocolAuthority.into());
    }
    pool.pending_target_bps = target_bps as u64;
    pool.pending_target_slot = Clock::get()?.slot.max(1);
    pool._v5_reserved[by_protocol_idx] = u8::from(protocol);
    msg!(
        "ProposeDeployTarget: {} -> {} bps, committable after {} slots",
        pool.deploy_target_bps,
        target_bps,
        deploy_target_timelock_slots(pool)
    );
    Ok(())
}

// ═══════════════════════════════════════════════════════════════
// 33: CommitDeployTarget (v5) — permissionless after the pool cooldown
// ═══════════════════════════════════════════════════════════════

fn process_commit_deploy_target(program_id: &Pubkey, accounts: &[AccountInfo]) -> ProgramResult {
    let accounts_iter = &mut accounts.iter();
    let signer = next_account_info(accounts_iter)?;
    let pool_pda = next_account_info(accounts_iter)?;
    if !signer.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    validate_account_owner(pool_pda, program_id)?;
    validate_account_not_empty(pool_pda)?;
    validate_account_writable(pool_pda)?;
    let mut pool_data = pool_pda.try_borrow_mut_data()?;
    let pool = pool_from_data_mut(&mut pool_data[..])?;
    if pool.is_initialized != 1 || !pool.validate_discriminator() {
        return Err(StakeError::InvalidAccount.into());
    }
    validate_pool_version(pool)?;
    let now = Clock::get()?.slot;
    if pool.pending_target_slot == 0
        || now < pool.pending_target_slot.saturating_add(deploy_target_timelock_slots(pool))
    {
        return Err(StakeError::NoPendingDeployTarget.into());
    }
    let t = u16::try_from(pool.pending_target_bps).map_err(|_| StakeError::InvalidDeployConfig)?;
    pool.deploy_target_bps = t;
    pool.pending_target_bps = 0;
    pool.pending_target_slot = 0;
    pool._v5_reserved[state::V5_RESERVED_IDX_PENDING_BY_PROTOCOL] = 0;
    msg!("CommitDeployTarget: deploy target now {} bps", t);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytemuck::Zeroable;

    // ── N7 (CONSOLIDATED-PLAN §2.2): apply_minimum_liquidity_lock ───────────

    #[test]
    fn n7_genesis_deposit_above_minimum_liquidity_carves_out_dead_shares() {
        let lp_to_mint = state::MINIMUM_LIQUIDITY + 1;
        let mint_amount = apply_minimum_liquidity_lock(0, lp_to_mint).unwrap();
        assert_eq!(
            mint_amount, 1,
            "genesis mint = lp_to_mint - MINIMUM_LIQUIDITY"
        );
    }

    #[test]
    fn n7_genesis_deposit_at_exactly_minimum_liquidity_rejected() {
        // mint_amount would be exactly 0 — reject rather than mint 0 real LP
        // while still transferring the depositor's collateral in.
        let err = apply_minimum_liquidity_lock(0, state::MINIMUM_LIQUIDITY).unwrap_err();
        assert_eq!(err, StakeError::DepositBelowMinimumLiquidity.into());
    }

    #[test]
    fn n7_genesis_deposit_below_minimum_liquidity_rejected() {
        let err = apply_minimum_liquidity_lock(0, state::MINIMUM_LIQUIDITY - 1).unwrap_err();
        assert_eq!(err, StakeError::DepositBelowMinimumLiquidity.into());
    }

    #[test]
    fn n7_genesis_deposit_of_zero_lp_rejected_not_underflow_panic() {
        // Defense-in-depth: lp_to_mint=0 shouldn't reach this helper in production
        // (S-4's ZeroSharesMinted check runs first), but the helper itself must not
        // panic on checked_sub underflow if it ever did.
        let err = apply_minimum_liquidity_lock(0, 0).unwrap_err();
        assert_eq!(err, StakeError::DepositBelowMinimumLiquidity.into());
    }

    #[test]
    fn n7_non_genesis_deposit_mints_full_amount_unchanged() {
        // total_lp_supply_before != 0 -> not genesis -> pass through unchanged,
        // even for amounts far below MINIMUM_LIQUIDITY (only the pool's FIRST
        // deposit ever pays the dead-share floor).
        assert_eq!(apply_minimum_liquidity_lock(1, 1).unwrap(), 1);
        assert_eq!(apply_minimum_liquidity_lock(1_000_000, 5).unwrap(), 5);
        assert_eq!(
            apply_minimum_liquidity_lock(42, state::MINIMUM_LIQUIDITY).unwrap(),
            state::MINIMUM_LIQUIDITY
        );
    }

    /// MUTATION CHECK (requested by the coordinator's verification-pass addendum):
    /// if the dead-share carve-out were removed (i.e. apply_minimum_liquidity_lock
    /// degenerated to `Ok(lp_to_mint)` unconditionally, matching pre-N7 behavior),
    /// this harness's own invariant — genesis mint_amount < lp_to_mint whenever
    /// MINIMUM_LIQUIDITY > 0 — would need to fail. We assert the CURRENT (fixed)
    /// behavior directly against that mutated baseline to make the regression
    /// this test would catch explicit and auditable, without needing to actually
    /// revert the source: the pre-N7 formula computed here inline is exactly
    /// `Ok(lp_to_mint)`, and we assert our real function's output is STRICTLY LESS
    /// than that baseline at genesis — i.e. the dead-share floor is actually being
    /// deducted, not a no-op.
    #[test]
    fn n7_mutation_check_dead_share_floor_is_strictly_deducted_at_genesis() {
        let lp_to_mint = state::MINIMUM_LIQUIDITY + 12_345;
        let pre_n7_baseline_mint_amount = lp_to_mint; // what `Ok(lp_to_mint)` (the mutant) would return
        let actual_mint_amount = apply_minimum_liquidity_lock(0, lp_to_mint).unwrap();
        assert!(
            actual_mint_amount < pre_n7_baseline_mint_amount,
            "N7 REGRESSION: genesis mint_amount ({actual_mint_amount}) must be strictly less \
             than the un-mitigated lp_to_mint ({pre_n7_baseline_mint_amount}) — if these are \
             equal, the dead-share carve-out has been silently removed"
        );
        assert_eq!(
            pre_n7_baseline_mint_amount - actual_mint_amount,
            state::MINIMUM_LIQUIDITY,
            "the deducted amount must be exactly MINIMUM_LIQUIDITY, not some other value"
        );
    }

    // ── #242 timelock_window_elapsed (pure helper) ──────────────────────────
    #[test]
    fn timelock_not_elapsed_before_window() {
        // proposed at 1000, 432_000-slot window ⇒ earliest = 433_000.
        assert_eq!(
            timelock_window_elapsed(1_000, TIMELOCK_SLOTS, 1_000).unwrap(),
            false
        );
        assert_eq!(
            timelock_window_elapsed(1_000, TIMELOCK_SLOTS, 433_000 - 1).unwrap(),
            false
        );
    }

    #[test]
    fn timelock_elapsed_at_or_after_window() {
        // Boundary is inclusive: now == proposed + window ⇒ elapsed.
        assert_eq!(
            timelock_window_elapsed(1_000, TIMELOCK_SLOTS, 1_000 + TIMELOCK_SLOTS).unwrap(),
            true
        );
        assert_eq!(
            timelock_window_elapsed(1_000, TIMELOCK_SLOTS, 1_000 + TIMELOCK_SLOTS + 5).unwrap(),
            true
        );
    }

    #[test]
    fn timelock_overflow_is_error_not_panic() {
        assert_eq!(
            timelock_window_elapsed(u64::MAX, TIMELOCK_SLOTS, u64::MAX),
            Err(StakeError::Overflow.into())
        );
    }

    // ── #242 StakePool pending-cooldown accessors round-trip ────────────────
    #[test]
    fn pending_cooldown_accessors_roundtrip_and_default_zero() {
        let mut pool = StakePool::zeroed();
        // Fresh (zeroed) pool ⇒ no active proposal.
        assert_eq!(pool.pending_cooldown_slots(), 0);
        assert_eq!(pool.cooldown_proposed_at_slot(), 0);
        pool.set_pending_cooldown_slots(987_654);
        pool.set_cooldown_proposed_at_slot(42);
        assert_eq!(pool.pending_cooldown_slots(), 987_654);
        assert_eq!(pool.cooldown_proposed_at_slot(), 42);
        // Clearing the proposal slot restores the sentinel.
        pool.set_cooldown_proposed_at_slot(0);
        assert_eq!(pool.cooldown_proposed_at_slot(), 0);
    }

    #[test]
    fn pending_cooldown_bytes_do_not_collide_with_neighbors() {
        // _reserved[10..26] must not disturb the discriminator/version[0..9],
        // market_resolved[9], tranche[32+], or realized_junior_loss[51..59].
        let mut pool = StakePool::zeroed();
        pool.set_discriminator();
        pool.set_market_resolved(true);
        pool.set_realized_junior_loss(7_777);
        pool.set_tranche_enabled(true);
        pool.set_pending_cooldown_slots(u64::MAX);
        pool.set_cooldown_proposed_at_slot(123);
        assert!(pool.validate_discriminator());
        assert_eq!(pool.version(), StakePool::CURRENT_VERSION);
        assert!(pool.market_resolved());
        assert!(pool.tranche_enabled());
        assert_eq!(pool.realized_junior_loss(), 7_777);
        assert_eq!(pool.pending_cooldown_slots(), u64::MAX);
        assert_eq!(pool.cooldown_proposed_at_slot(), 123);
    }

    #[test]
    fn return_insurance_rejects_admin_ata_not_owned_by_admin() {
        use solana_program::account_info::AccountInfo;

        let program_id = Pubkey::new_from_array([9u8; 32]);
        let admin_key = Pubkey::new_from_array([1u8; 32]);
        let pool_key = Pubkey::new_from_array([2u8; 32]);
        let admin_ata_key = Pubkey::new_from_array([3u8; 32]);
        let vault_key = Pubkey::new_from_array([4u8; 32]);
        let collateral_mint = Pubkey::new_from_array([5u8; 32]);
        let other_owner = Pubkey::new_from_array([6u8; 32]);

        let mut pool = StakePool::zeroed();
        pool.is_initialized = 1;
        pool.admin = admin_key.to_bytes();
        pool.vault = vault_key.to_bytes();
        pool.collateral_mint = collateral_mint.to_bytes();
        pool.total_flushed = 100;
        pool.total_returned = 0;
        pool.set_discriminator();

        let mut pool_data = bytemuck::bytes_of(&pool).to_vec();

        let mut admin_ata_data = vec![0u8; crate::spl_token::state::ACCOUNT_LEN];
        admin_ata_data[0..32].copy_from_slice(collateral_mint.as_ref());
        admin_ata_data[32..64].copy_from_slice(other_owner.as_ref());

        let mut vault_data = vec![0u8; crate::spl_token::state::ACCOUNT_LEN];

        let mut admin_lamports = 0u64;
        let mut pool_lamports = 0u64;
        let mut admin_ata_lamports = 0u64;
        let mut vault_lamports = 0u64;
        let mut token_program_lamports = 0u64;

        let mut admin_data = vec![];
        let mut token_program_data = vec![];

        let token_program_id = crate::spl_token::id();
        let system_program_id = solana_program::system_program::id();

        let accounts = vec![
            AccountInfo::new(
                &admin_key,
                true,
                false,
                &mut admin_lamports,
                &mut admin_data,
                &system_program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &pool_key,
                false,
                true,
                &mut pool_lamports,
                &mut pool_data,
                &program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &admin_ata_key,
                false,
                true,
                &mut admin_ata_lamports,
                &mut admin_ata_data,
                &token_program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &vault_key,
                false,
                true,
                &mut vault_lamports,
                &mut vault_data,
                &token_program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &token_program_id,
                false,
                false,
                &mut token_program_lamports,
                &mut token_program_data,
                &system_program_id,
                false,
                0,
            ),
        ];

        let result = process(
            &program_id,
            &accounts,
            &[
                10u8, // ReturnInsurance
                10, 0, 0, 0, 0, 0, 0, 0, // amount = 10u64 little-endian
            ],
        );

        assert!(
        matches!(result, Err(e) if e == StakeError::Unauthorized.into()),
        "ReturnInsurance should reject admin_ata when the token account owner is not the admin signer"
    );
    }

    // #185 regression: disabling HWM must NOT clobber the stored floor, so that
    // a later re-enable preserves the operator's original floor. The disable
    // path skips validate_hwm_floor_bps and typically carries hwm_floor_bps=0;
    // before the fix that 0 overwrote the stored floor.
    #[test]
    fn test_apply_hwm_config_disable_preserves_floor() {
        let mut pool = StakePool::zeroed();

        // Enable with a real floor.
        apply_hwm_config(&mut pool, true, 5000);
        assert!(pool.hwm_enabled());
        assert_eq!(pool.hwm_floor_bps(), 5000);

        // Disable with the validation-skipped sentinel (0): floor must survive.
        apply_hwm_config(&mut pool, false, 0);
        assert!(!pool.hwm_enabled(), "disable must clear the enabled flag");
        assert_eq!(
            pool.hwm_floor_bps(),
            5000,
            "disabling HWM must preserve the previously stored floor"
        );

        // Re-enable without re-specifying the floor (0 again): the preserved
        // floor remains in effect because disable never wiped it.
        apply_hwm_config(&mut pool, true, 0);
        assert!(pool.hwm_enabled());
        // Re-enabling with an explicit 0 floor IS an intentional write (the
        // enable path is validated upstream), so the floor now tracks the arg.
        assert_eq!(pool.hwm_floor_bps(), 0);
    }

    // Enabling always writes the supplied (upstream-validated) floor.
    #[test]
    fn test_apply_hwm_config_enable_writes_floor() {
        let mut pool = StakePool::zeroed();

        apply_hwm_config(&mut pool, true, 7500);
        assert!(pool.hwm_enabled());
        assert_eq!(pool.hwm_floor_bps(), 7500);

        // Re-enable with a different floor overwrites it.
        apply_hwm_config(&mut pool, true, 9000);
        assert!(pool.hwm_enabled());
        assert_eq!(pool.hwm_floor_bps(), 9000);
    }

    // ── #196: hwm_floor_bps must be bounded strictly below 100% ──
    //
    // The HWM floor is a per-epoch drain rate limiter, not a kill switch. At exactly
    // 10_000 (100%) the floor equals the high-water mark and — because refresh_hwm
    // keeps the mark >= current TVL and re-anchors it every new epoch — EVERY positive
    // withdrawal is permanently blocked (a pool-wide freeze that survives epoch
    // rollover). validate_hwm_floor_bps must therefore reject 100% (and anything above
    // the cap) while still accepting the full legitimate rate-limiter range.

    #[test]
    fn test_validate_hwm_floor_bps_rejects_100_percent_and_above_cap() {
        // The exact freeze value from #196.
        assert!(
            validate_hwm_floor_bps(10_000).is_err(),
            "100% floor must be rejected: it permanently freezes all withdrawals (#196)"
        );
        // One basis point past the cap, and the u16 extreme, must also be rejected.
        assert!(validate_hwm_floor_bps(MAX_HWM_FLOOR_BPS + 1).is_err());
        assert!(validate_hwm_floor_bps(u16::MAX).is_err());
    }

    #[test]
    fn test_validate_hwm_floor_bps_rejects_zero() {
        // Unchanged: a 0 floor offers no anti-drain protection and is rejected on the
        // (validated) enable path.
        assert!(validate_hwm_floor_bps(0).is_err());
    }

    #[test]
    fn test_validate_hwm_floor_bps_accepts_legitimate_range_up_to_cap() {
        // Every legitimate rate-limiter floor, including the new maximum, is accepted.
        for bps in [1u16, 5_000, 7_500, MAX_HWM_FLOOR_BPS] {
            assert!(
                validate_hwm_floor_bps(bps).is_ok(),
                "{bps} bps is a valid non-freezing floor and must be accepted"
            );
        }
        // The cap is strictly below 100%, so a withdrawal margin always exists.
        assert!(MAX_HWM_FLOOR_BPS < 10_000);
    }

    // Behavioral proof through the same math the withdraw gate calls
    // (processor.rs withdraw path -> math::hwm_floor / hwm_withdrawal_allowed): at the
    // capped maximum a healthy pool still permits a positive withdrawal (the feature
    // stays a limiter), whereas the now-rejected 100% value blocked even a 1-unit exit.
    #[test]
    fn test_capped_floor_preserves_a_withdrawal_margin() {
        use crate::math::{hwm_floor, hwm_withdrawal_allowed};

        let tvl: u64 = 1_000_000;
        let hwm = tvl; // refresh_hwm invariant: hwm >= current_tvl

        let floor = hwm_floor(hwm, MAX_HWM_FLOOR_BPS).expect("floor computes");
        assert!(floor < tvl, "capped floor must leave a withdrawable margin");
        let margin = tvl - floor; // 100_000 at 9_000 bps (10% of peak)
        assert!(margin > 0);
        assert!(
            hwm_withdrawal_allowed(tvl - margin, hwm, MAX_HWM_FLOOR_BPS),
            "a withdrawal down to the floor must be allowed at the cap"
        );

        // Contrast: the rejected 100% value blocks even a single unit.
        assert!(
            !hwm_withdrawal_allowed(tvl - 1, hwm, 10_000),
            "100% floor (now rejected by the setter) would block every withdrawal"
        );
    }

    // ── #199: length-checked bytemuck reinterpretation helpers ──
    //
    // Every handler reinterprets account data via these helpers. They must return a
    // clean ProgramError on an undersized/zero-length buffer instead of panicking on
    // the `[..SIZE]` slice (the #199 bug), and must succeed on a correctly-sized buffer.
    // The attack shape: a StakeDeposit-sized buffer (STAKE_DEPOSIT_SIZE < STAKE_POOL_SIZE)
    // passed where a pool is expected.

    #[test]
    fn test_pool_helpers_reject_undersized_without_panic() {
        assert!(
            STAKE_DEPOSIT_SIZE < STAKE_POOL_SIZE,
            "deposit-sized buffer is a valid undersize"
        );
        let mut deposit_sized = vec![0u8; STAKE_DEPOSIT_SIZE];
        assert!(
            pool_from_data_mut(&mut deposit_sized).is_err(),
            "mut: undersized -> Err, not panic"
        );
        assert!(
            pool_from_data(&deposit_sized).is_err(),
            "ro: undersized -> Err, not panic"
        );

        let mut one_short = vec![0u8; STAKE_POOL_SIZE - 1];
        assert!(pool_from_data_mut(&mut one_short).is_err());
        assert!(pool_from_data(&one_short).is_err());

        let mut empty: Vec<u8> = Vec::new();
        assert!(pool_from_data_mut(&mut empty).is_err());
        assert!(pool_from_data(&empty).is_err());
    }

    #[test]
    fn test_pool_helpers_accept_exact_and_oversized() {
        let mut buf = vec![0u8; STAKE_POOL_SIZE];
        let pool = pool_from_data_mut(&mut buf).expect("exact-size buffer must be Ok (mut)");
        assert_eq!(pool.is_initialized, 0);
        assert!(
            pool_from_data(&buf).is_ok(),
            "exact-size buffer must be Ok (ro)"
        );
        // Real Solana accounts may carry trailing bytes; only the first SIZE are read.
        let mut over = vec![0u8; STAKE_POOL_SIZE + 32];
        assert!(
            pool_from_data_mut(&mut over).is_ok(),
            "oversized buffer must be Ok"
        );
    }

    #[test]
    fn test_deposit_helpers_reject_undersized_without_panic() {
        let mut short = vec![0u8; STAKE_DEPOSIT_SIZE - 1];
        assert!(deposit_from_data_mut(&mut short).is_err());
        assert!(deposit_from_data(&short).is_err());
        let empty: Vec<u8> = Vec::new();
        assert!(deposit_from_data(&empty).is_err());
    }

    #[test]
    fn test_deposit_helpers_accept_exact_size() {
        let mut buf = vec![0u8; STAKE_DEPOSIT_SIZE];
        assert!(deposit_from_data_mut(&mut buf).is_ok());
        assert!(deposit_from_data(&buf).is_ok());
    }

    /// #210 PoC: `SetMarketResolved` must reject a non-writable pool account
    /// before mutating its state, like every other state-mutating handler.
    #[test]
    fn poc_set_market_resolved_should_reject_readonly_pool_account() {
        let program_id = Pubkey::new_from_array([9u8; 32]);
        let admin_key = Pubkey::new_from_array([1u8; 32]);
        let pool_key = Pubkey::new_from_array([2u8; 32]);
        let system_program_id = solana_program::system_program::id();

        let mut pool = StakePool::zeroed();
        pool.is_initialized = 1;
        pool.admin = admin_key.to_bytes();
        pool.set_discriminator();
        pool.set_market_resolved(false);

        let mut pool_data = bytemuck::bytes_of(&pool).to_vec();

        let mut admin_lamports = 0u64;
        let mut pool_lamports = 0u64;

        let mut admin_data = vec![];

        let accounts = vec![
            AccountInfo::new(
                &admin_key,
                true,
                false,
                &mut admin_lamports,
                &mut admin_data,
                &system_program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &pool_key,
                false,
                false, // intentionally NOT writable
                &mut pool_lamports,
                &mut pool_data,
                &program_id,
                false,
                0,
            ),
        ];

        let result = process(&program_id, &accounts, &[18u8]);

        assert_eq!(
            result,
            Err(StakeError::InvalidAccount.into()),
            "SetMarketResolved should fail with InvalidAccount for a read-only pool account"
        );
    }

    /// H-1: SetMarketResolved must reject when flushed insurance has not been
    /// recovered from the wrapper (total_flushed > total_recovered_from_wrapper)
    /// — defense-in-depth mirroring the primary gate on AdminResolveMarket.
    #[test]
    fn h1_set_market_resolved_blocks_when_flushed_not_returned() {
        let program_id = Pubkey::new_from_array([9u8; 32]);
        let admin_key = Pubkey::new_from_array([1u8; 32]);
        let pool_key = Pubkey::new_from_array([2u8; 32]);
        let system_program_id = solana_program::system_program::id();

        let mut pool = StakePool::zeroed();
        pool.is_initialized = 1;
        pool.admin = admin_key.to_bytes();
        pool.total_flushed = 500;
        pool.total_returned = 200; // 300 outstanding
        pool.set_discriminator();

        let mut pool_data = bytemuck::bytes_of(&pool).to_vec();
        let mut admin_lamports = 0u64;
        let mut pool_lamports = 0u64;
        let mut admin_data = vec![];

        let accounts = vec![
            AccountInfo::new(
                &admin_key,
                true,
                false,
                &mut admin_lamports,
                &mut admin_data,
                &system_program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &pool_key,
                false,
                true,
                &mut pool_lamports,
                &mut pool_data,
                &program_id,
                false,
                0,
            ),
        ];

        let result = process(&program_id, &accounts, &[18u8]);
        assert_eq!(
            result,
            Err(StakeError::InsuranceLossOutstanding.into()),
            "SetMarketResolved must reject while total_flushed > total_recovered_from_wrapper"
        );
    }

    /// H-1 RE-REVIEW REGRESSION: SetMarketResolved must STILL reject when
    /// `total_returned` alone has caught up with `total_flushed` via
    /// `ReturnInsurance`-style bookkeeping (admin's own wallet -> pool.vault, no
    /// wrapper CPI) but `total_recovered_from_wrapper` has NOT. This is exactly
    /// the H-1 re-review finding: gating on `total_returned` let an admin
    /// satisfy the check without ever recovering the flushed capital from the
    /// wrapper, stranding it forever post-resolution.
    #[test]
    fn h1_set_market_resolved_blocks_when_only_total_returned_caught_up() {
        let program_id = Pubkey::new_from_array([9u8; 32]);
        let admin_key = Pubkey::new_from_array([1u8; 32]);
        let pool_key = Pubkey::new_from_array([2u8; 32]);
        let system_program_id = solana_program::system_program::id();

        let mut pool = StakePool::zeroed();
        pool.is_initialized = 1;
        pool.admin = admin_key.to_bytes();
        pool.total_flushed = 500;
        pool.total_returned = 500; // fully "returned" via ReturnInsurance-style bookkeeping
        pool.total_recovered_from_wrapper = 0; // but NOTHING actually recovered from the wrapper
        pool.set_discriminator();

        let mut pool_data = bytemuck::bytes_of(&pool).to_vec();
        let mut admin_lamports = 0u64;
        let mut pool_lamports = 0u64;
        let mut admin_data = vec![];

        let accounts = vec![
            AccountInfo::new(
                &admin_key,
                true,
                false,
                &mut admin_lamports,
                &mut admin_data,
                &system_program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &pool_key,
                false,
                true,
                &mut pool_lamports,
                &mut pool_data,
                &program_id,
                false,
                0,
            ),
        ];

        let result = process(&program_id, &accounts, &[18u8]);
        assert_eq!(
            result,
            Err(StakeError::InsuranceLossOutstanding.into()),
            "SetMarketResolved must reject on total_returned alone — total_recovered_from_wrapper is the correct gate"
        );

        let pool_after = pool_from_data(&pool_data).unwrap();
        assert!(
            !pool_after.market_resolved(),
            "pool must NOT be marked resolved"
        );
    }

    /// H-1: SetMarketResolved succeeds once total_recovered_from_wrapper has
    /// caught up with total_flushed (nothing outstanding to recover from the
    /// wrapper).
    #[test]
    fn h1_set_market_resolved_allows_when_fully_recovered_from_wrapper() {
        let program_id = Pubkey::new_from_array([9u8; 32]);
        let admin_key = Pubkey::new_from_array([1u8; 32]);
        let pool_key = Pubkey::new_from_array([2u8; 32]);
        let system_program_id = solana_program::system_program::id();

        let mut pool = StakePool::zeroed();
        pool.is_initialized = 1;
        pool.admin = admin_key.to_bytes();
        pool.total_flushed = 500;
        pool.total_returned = 500;
        pool.total_recovered_from_wrapper = 500; // fully recovered FROM THE WRAPPER
        pool.set_discriminator();

        let mut pool_data = bytemuck::bytes_of(&pool).to_vec();
        let mut admin_lamports = 0u64;
        let mut pool_lamports = 0u64;
        let mut admin_data = vec![];

        let accounts = vec![
            AccountInfo::new(
                &admin_key,
                true,
                false,
                &mut admin_lamports,
                &mut admin_data,
                &system_program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &pool_key,
                false,
                true,
                &mut pool_lamports,
                &mut pool_data,
                &program_id,
                false,
                0,
            ),
        ];

        let result = process(&program_id, &accounts, &[18u8]);
        assert!(
            result.is_ok(),
            "SetMarketResolved must succeed once fully recovered from wrapper: {result:?}"
        );

        let pool_after = pool_from_data(&pool_data).unwrap();
        assert!(pool_after.market_resolved(), "pool must be marked resolved");
    }

    /// C-1: AdminResolveMarket must reject a signer who is not pool.admin,
    /// proving the new CPI proxy is admin-gated. This path returns before the
    /// wrapper CPI is ever issued, so no real percolator program is needed.
    #[test]
    fn c1_admin_resolve_market_rejects_non_admin_signer() {
        let program_id = Pubkey::new_from_array([9u8; 32]);
        let admin_key = Pubkey::new_from_array([1u8; 32]);
        let attacker_key = Pubkey::new_from_array([0xAAu8; 32]);
        let pool_key = Pubkey::new_from_array([2u8; 32]);
        let slab_key = Pubkey::new_from_array([3u8; 32]);
        let percolator_program_id = Pubkey::new_from_array([4u8; 32]);
        let system_program_id = solana_program::system_program::id();

        let mut pool = StakePool::zeroed();
        pool.is_initialized = 1;
        pool.admin = admin_key.to_bytes(); // real admin — attacker will sign instead
        pool.slab = slab_key.to_bytes();
        pool.percolator_program = percolator_program_id.to_bytes();
        pool.bump = 255;
        pool.set_discriminator();

        let mut pool_data = bytemuck::bytes_of(&pool).to_vec();
        let mut attacker_lamports = 0u64;
        let mut pool_lamports = 0u64;
        let mut slab_lamports = 0u64;
        let mut program_lamports = 0u64;
        let mut attacker_data = vec![];
        let mut slab_data = vec![];
        let mut program_data = vec![];

        let accounts = vec![
            AccountInfo::new(
                &attacker_key,
                true,
                false,
                &mut attacker_lamports,
                &mut attacker_data,
                &system_program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &pool_key,
                false,
                false,
                &mut pool_lamports,
                &mut pool_data,
                &program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &slab_key,
                false,
                true,
                &mut slab_lamports,
                &mut slab_data,
                &percolator_program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &percolator_program_id,
                false,
                false,
                &mut program_lamports,
                &mut program_data,
                &system_program_id,
                true,
                0,
            ),
        ];

        let result = process(&program_id, &accounts, &[24u8]);
        assert_eq!(
            result,
            Err(StakeError::Unauthorized.into()),
            "AdminResolveMarket must reject a signer that is not pool.admin"
        );
    }

    /// H-1: AdminResolveMarket must reject while flushed insurance is
    /// outstanding — this is the PRIMARY enforcement point (see doc comment on
    /// process_admin_resolve_market). Reached before the wrapper CPI, so no real
    /// percolator program is needed to observe the rejection.
    #[test]
    fn h1_admin_resolve_market_blocks_when_flushed_not_returned() {
        let program_id = Pubkey::new_from_array([9u8; 32]);
        let admin_key = Pubkey::new_from_array([1u8; 32]);
        let pool_key = Pubkey::new_from_array([2u8; 32]);
        let slab_key = Pubkey::new_from_array([3u8; 32]);
        let percolator_program_id = Pubkey::new_from_array([4u8; 32]);
        let system_program_id = solana_program::system_program::id();

        let mut pool = StakePool::zeroed();
        pool.is_initialized = 1;
        pool.admin = admin_key.to_bytes();
        pool.slab = slab_key.to_bytes();
        pool.percolator_program = percolator_program_id.to_bytes();
        pool.bump = 255;
        pool.total_flushed = 1_000;
        pool.total_returned = 400; // 600 outstanding
        pool.set_discriminator();

        let mut pool_data = bytemuck::bytes_of(&pool).to_vec();
        let mut admin_lamports = 0u64;
        let mut pool_lamports = 0u64;
        let mut slab_lamports = 0u64;
        let mut program_lamports = 0u64;
        let mut admin_data = vec![];
        let mut slab_data = vec![];
        let mut program_data = vec![];

        let accounts = vec![
            AccountInfo::new(
                &admin_key,
                true,
                false,
                &mut admin_lamports,
                &mut admin_data,
                &system_program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &pool_key,
                false,
                false,
                &mut pool_lamports,
                &mut pool_data,
                &program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &slab_key,
                false,
                true,
                &mut slab_lamports,
                &mut slab_data,
                &percolator_program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &percolator_program_id,
                false,
                false,
                &mut program_lamports,
                &mut program_data,
                &system_program_id,
                true,
                0,
            ),
        ];

        let result = process(&program_id, &accounts, &[24u8]);
        assert_eq!(
            result,
            Err(StakeError::InsuranceLossOutstanding.into()),
            "AdminResolveMarket must reject while total_flushed > total_returned (H-1)"
        );
    }

    /// C-1: AdminResolveMarket must reject a mismatched slab account (not
    /// pool.slab) before ever reaching the CPI.
    #[test]
    fn c1_admin_resolve_market_rejects_wrong_slab() {
        let program_id = Pubkey::new_from_array([9u8; 32]);
        let admin_key = Pubkey::new_from_array([1u8; 32]);
        let pool_key = Pubkey::new_from_array([2u8; 32]);
        let real_slab_key = Pubkey::new_from_array([3u8; 32]);
        let wrong_slab_key = Pubkey::new_from_array([0xBBu8; 32]);
        let percolator_program_id = Pubkey::new_from_array([4u8; 32]);
        let system_program_id = solana_program::system_program::id();

        let mut pool = StakePool::zeroed();
        pool.is_initialized = 1;
        pool.admin = admin_key.to_bytes();
        pool.slab = real_slab_key.to_bytes();
        pool.percolator_program = percolator_program_id.to_bytes();
        pool.bump = 255;
        pool.set_discriminator();

        let mut pool_data = bytemuck::bytes_of(&pool).to_vec();
        let mut admin_lamports = 0u64;
        let mut pool_lamports = 0u64;
        let mut slab_lamports = 0u64;
        let mut program_lamports = 0u64;
        let mut admin_data = vec![];
        let mut slab_data = vec![];
        let mut program_data = vec![];

        let accounts = vec![
            AccountInfo::new(
                &admin_key,
                true,
                false,
                &mut admin_lamports,
                &mut admin_data,
                &system_program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &pool_key,
                false,
                false,
                &mut pool_lamports,
                &mut pool_data,
                &program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &wrong_slab_key,
                false,
                true,
                &mut slab_lamports,
                &mut slab_data,
                &percolator_program_id,
                false,
                0,
            ),
            AccountInfo::new(
                &percolator_program_id,
                false,
                false,
                &mut program_lamports,
                &mut program_data,
                &system_program_id,
                true,
                0,
            ),
        ];

        let result = process(&program_id, &accounts, &[24u8]);
        assert_eq!(
            result,
            Err(StakeError::InvalidPda.into()),
            "AdminResolveMarket must reject a slab account that doesn't match pool.slab"
        );
    }

    // ── S1 / S2 (2026-10-14): terminal surplus routing and the S2 backlog counter ──────────

    fn v5_pool(risk_mode: u8) -> state::StakePool {
        let mut p = state::StakePool::zeroed();
        p.is_initialized = 1;
        p.set_discriminator();
        p.risk_mode = risk_mode;
        p.pool_mode = 0;
        p
    }

    /// S2: a wrapper fee payout accrued while a FIRST_LOSS pool has no real staker is consumed
    /// from the cursor (not booked) AND recorded as owed to the creator. NEGATIVE CONTROL: on
    /// aebbff6 the backlog counter does not exist (bytes 472..480 stay 0).
    #[test]
    fn s2_backlog_is_recorded_as_owed_to_the_creator() {
        let mut p = v5_pool(state::RISK_MODE_FIRST_LOSS);
        p.total_deposited = state::MINIMUM_LIQUIDITY + 1;
        p.total_lp_supply = state::MINIMUM_LIQUIDITY; // dead shares only
        p.set_fee_attribution_armed(true);
        let pv = p.total_pool_value().unwrap();
        accrue_fees_inner(&mut p, pv + 700, Some(500)).unwrap();
        assert_eq!(p.total_fees_earned, 0, "not booked to the dead shares");
        assert_eq!(p.mode0_fees_attributed, 500, "consumed from the cursor");
        assert_eq!(p.s2_backlog_owed_atoms(), 500, "owed to the creator");
        // A second payout while still empty accumulates; once a real staker exists, fees book.
        accrue_fees_inner(&mut p, pv + 900, Some(700)).unwrap();
        assert_eq!(p.s2_backlog_owed_atoms(), 700);
        p.total_lp_supply = state::MINIMUM_LIQUIDITY + 10;
        accrue_fees_inner(&mut p, pv + 1_000, Some(800)).unwrap();
        assert_eq!(p.total_fees_earned, 100, "post-stake fees go to stakers");
        assert_eq!(p.s2_backlog_owed_atoms(), 700, "backlog untouched by later fees");
        // FEE_ONLY pools never record a backlog (they are paid nothing).
        let mut q = v5_pool(state::RISK_MODE_FEE_ONLY);
        q.total_lp_supply = state::MINIMUM_LIQUIDITY;
        q.set_fee_attribution_armed(true);
        accrue_fees_inner(&mut q, 500, Some(500)).unwrap();
        assert_eq!(q.s2_backlog_owed_atoms(), 0);
    }

    /// GH#322: the wrapper counter is a payout ledger for FIRST_LOSS pools only. A FEE_ONLY mode-0
    /// pool with real stakers books nothing from a counter jump (the CloseSlab re-book moves it
    /// with no transfer), armed or not; FIRST_LOSS keeps #290 attribution; the slab stays required.
    /// NEGATIVE CONTROL: on 3a7c4dd9 the FEE_ONLY pool books min(surplus, jump) = 500.
    #[test]
    fn fee_only_pool_never_attributes_wrapper_counter() {
        for (mode, want) in [
            (state::RISK_MODE_FIRST_LOSS, 500),
            (state::RISK_MODE_FEE_ONLY, 0),
        ] {
            for armed in [false, true] {
                let mut p = v5_pool(mode);
                p.total_deposited = state::MINIMUM_LIQUIDITY + 1_000;
                p.total_lp_supply = state::MINIMUM_LIQUIDITY + 1_000; // real stakers
                p.set_fee_attribution_armed(armed);
                let pv = p.total_pool_value().unwrap();
                accrue_fees_inner(&mut p, pv + 700, Some(500)).unwrap();
                assert_eq!(p.total_fees_earned, want, "risk mode {mode}, armed {armed}");
                assert_eq!(
                    p.mode0_fees_attributed, want,
                    "risk mode {mode}, armed {armed}"
                );
                assert_eq!(
                    accrue_fees_inner(&mut p, pv, None),
                    Err(StakeError::InvalidAccount.into()),
                    "risk mode {mode}: the slab stays required"
                );
            }
        }
    }

    /// CLOSE-OUT RULE (2026-10-14, every v5 mode): the seed record (457..464, u56 + flag byte 333
    /// bit 0) round-trips and saturates; an unrecorded pool has seed 0; the creator's share is
    /// `min(surplus, min(seed, creator class released) - all forwarded)` for FIRST_LOSS and
    /// FEE_ONLY alike, 0 on a legacy pool, and independent of the staker count, the S2 backlog,
    /// `total_flushed` and the old creator-takes-all conditions.
    /// NEGATIVE CONTROL: on f372fa2 / 96a90483 a FEE_ONLY pool with no real staker forwards the
    /// whole surplus (here 7M) and a FIRST_LOSS pool with `total_flushed == 0` likewise.
    #[test]
    fn closeout_seed_record_caps_the_creator_share_every_mode() {
        for mode in [state::RISK_MODE_FIRST_LOSS, state::RISK_MODE_FEE_ONLY] {
            for lp in [0, state::MINIMUM_LIQUIDITY, state::MINIMUM_LIQUIDITY + 10] {
                for flushed in [0u64, 5] {
                    let mut p = v5_pool(mode);
                    p.total_lp_supply = lp;
                    p.total_flushed = flushed;
                    assert!(!p.creator_seed_recorded());
                    // Bytes without the flag are not a record (a pre-build pool).
                    p._v5_reserved[state::V5_RESERVED_CREATOR_SEED].copy_from_slice(&[9; 7]);
                    assert_eq!(p.creator_seed_atoms(), 0, "no record, no seed");
                    assert_eq!(p.closeout_creator_share(7_000_000, None), 0);
                    p.record_creator_seed(5_000_000);
                    assert!(p.creator_seed_recorded());
                    assert_eq!(p.creator_seed_atoms(), 5_000_000);
                    p.set_s2_backlog_owed_atoms(999);
                    assert_eq!(p.closeout_creator_share(7_000_000, None), 5_000_000);
                    assert_eq!(p.closeout_creator_share(3_000_000, None), 3_000_000);
                    assert_eq!(p.closeout_creator_share(7_000_000, Some(4_000_000)), 4_000_000);
                    // Both forwarded counters count (448 from earlier builds, 464 now).
                    p.creator_forwarded_atoms = 1_000_000;
                    p.set_creator_surplus_forwarded_atoms(1_500_000);
                    assert_eq!(p.creator_total_forwarded_atoms(), 2_500_000);
                    assert_eq!(p.creator_seed_remaining(), 2_500_000);
                    assert_eq!(p.closeout_creator_share(7_000_000, None), 2_500_000);
                    p.set_creator_surplus_forwarded_atoms(u64::MAX);
                    assert_eq!(p.closeout_creator_share(7_000_000, None), 0, "never negative");
                }
            }
        }
        let mut l = v5_pool(state::RISK_MODE_LEGACY);
        l.record_creator_seed(5_000_000);
        assert_eq!(l.closeout_creator_share(7_000_000, None), 0, "legacy: unchanged (0)");
        // Saturation and isolation from the S-6 flag (456), the 464..480 counters, the HWM bytes
        // around 333 and the unclaimed record at 281..288.
        let mut p = v5_pool(state::RISK_MODE_FEE_ONLY);
        p._v5_reserved[state::V5_RESERVED_IDX_PENDING_BY_PROTOCOL] = 1;
        p.set_hwm_floor_bps(0xffff);
        p.set_epoch_high_water_tvl(u64::MAX);
        p.record_creator_seed(u64::MAX);
        p.set_terminal_unclaimed_atoms(u64::MAX);
        assert_eq!(p.creator_seed_atoms(), state::CREATOR_SEED_MAX);
        assert_eq!(p.terminal_unclaimed_atoms(), u64::MAX, "exact, no saturation");
        assert_eq!(p._v5_reserved[state::V5_RESERVED_IDX_PENDING_BY_PROTOCOL], 1);
        assert_eq!(p.creator_surplus_forwarded_atoms(), 0);
        assert_eq!(p.s2_backlog_owed_atoms(), 0);
        assert_eq!(p.hwm_floor_bps(), 0xffff);
        assert_eq!(p.epoch_high_water_tvl(), u64::MAX);
        assert!(!p.hwm_enabled());
        assert_eq!(p.pool_mode, 0, "byte 280 (read by the wrapper) untouched");
        let bytes = bytemuck::bytes_of(&p);
        assert_eq!(&bytes[457..464], &[0xff; 7]);
        assert_eq!(bytes[333], state::CLOSEOUT_FLAG_SEED_RECORDED);
        assert_eq!(&bytes[281..288], &[0xff; 7]);
        assert_eq!(bytes[334], 0xff);
        assert_eq!(bytes[335], 0, "byte 335 still spare");
    }

    /// FEE_ONLY seed reader: pinned layout only, engine insurance at byte 925 (941 before the 083a0d08 port).
    #[test]
    fn fee_only_seed_reader_pinned_layout_only() {
        let mut d = vec![0u8; state::WRAPPER_MIN_MARKET_LEN];
        d[0..8].copy_from_slice(&state::WRAPPER_MAGIC.to_le_bytes());
        d[8..10].copy_from_slice(&state::WRAPPER_SUPPORTED_VERSION.to_le_bytes());
        d[state::WRAPPER_OFF_KIND] = state::WRAPPER_KIND_MARKET;
        d[925..941].copy_from_slice(&123_456u128.to_le_bytes());
        assert_eq!(state::read_wrapper_engine_insurance(&d), Some(123_456));
        let mut short = d.clone();
        short.truncate(state::WRAPPER_MIN_MARKET_LEN - 1);
        assert_eq!(state::read_wrapper_engine_insurance(&short), None);
        let mut v18 = d.clone();
        v18[8..10].copy_from_slice(&18u16.to_le_bytes());
        assert_eq!(state::read_wrapper_engine_insurance(&v18), None);
        let mut closed = d.clone();
        closed[state::WRAPPER_OFF_KIND] = state::WRAPPER_KIND_CLOSED_MARKET;
        assert_eq!(state::read_wrapper_engine_insurance(&closed), None);
    }

    /// The v5 tail bytes this change claims (464..480) do not alias any other field, and the
    /// S-6 flag at 456 is independent of them.
    #[test]
    fn s1_s2_reserved_bytes_do_not_alias() {
        let mut p = v5_pool(state::RISK_MODE_FIRST_LOSS);
        p.set_creator_surplus_forwarded_atoms(u64::MAX);
        p.set_s2_backlog_owed_atoms(0x0102_0304_0506_0708);
        p._v5_reserved[state::V5_RESERVED_IDX_PENDING_BY_PROTOCOL] = 1;
        assert_eq!(p.creator_surplus_forwarded_atoms(), u64::MAX);
        assert_eq!(p.s2_backlog_owed_atoms(), 0x0102_0304_0506_0708);
        assert_eq!(p.creator_forwarded_atoms, 0);
        assert_eq!(p.sync_cooldown_slots, 0);
        let bytes = bytemuck::bytes_of(&p);
        assert_eq!(&bytes[464..472], &u64::MAX.to_le_bytes());
        assert_eq!(&bytes[472..480], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(bytes[456], 1);
    }

    // GH#315 / PR #316: red on b50fe43 (Ok(()) instead of the refusal), green with the fix.
    fn gh315_call(
        mode: u8,
        f: impl FnOnce(&mut StakePool, &AccountInfo) -> ProgramResult,
    ) -> ProgramResult {
        let key = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let mut lamports = 0u64;
        let mut data = vec![0u8; 165];
        let vault = AccountInfo::new(&key, false, true, &mut lamports, &mut data, &owner, false, 0);
        let mut pool = StakePool::zeroed();
        pool.pool_mode = mode;
        f(&mut pool, &vault)
    }

    #[test]
    fn gh315_mode0_withdraw_without_slab_is_refused() {
        let r = gh315_call(0, |p, v| book_terminal_surplus_before_pricing(p, v, None, None));
        assert_eq!(r, Err(ProgramError::NotEnoughAccountKeys));
    }

    #[test]
    fn gh315_mode1_withdraw_without_slab_unaffected() {
        let r = gh315_call(1, |p, v| book_terminal_surplus_before_pricing(p, v, None, None));
        assert_eq!(r, Ok(()));
    }
}
