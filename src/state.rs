use bytemuck::{Pod, Zeroable};
use solana_program::pubkey::Pubkey;

/// 8-byte discriminator for StakePool accounts ("SPOOL_V1")
pub const STAKE_POOL_DISCRIMINATOR: [u8; 8] = [0x53, 0x50, 0x4F, 0x4F, 0x4C, 0x5F, 0x56, 0x31];
/// 8-byte discriminator for StakeDeposit accounts ("SDEP_V1\0")
pub const STAKE_DEPOSIT_DISCRIMINATOR: [u8; 8] = [0x53, 0x44, 0x45, 0x50, 0x5F, 0x56, 0x31, 0x00];

/// N7 (CONSOLIDATED-PLAN §2.2): dead-share floor locked at the pool's true genesis
/// deposit (`total_lp_supply == 0`, whether reached via `Deposit` or
/// `DepositJunior` — see `processor.rs::apply_minimum_liquidity_lock`, the single
/// shared choke point both bootstrap paths route through). `MINIMUM_LIQUIDITY`
/// worth of LP is counted into `pool.total_lp_supply` but NEVER actually
/// SPL-minted to any account — it is permanently unredeemable "dead" supply, the
/// classic Uniswap-V2-style anti-inflation floor. This forces the genesis
/// depositor (who would otherwise hold 100% of a brand-new pool and could donate
/// raw collateral + crank `AccrueFees` to inflate the tracked share price at
/// near-zero cost) to permanently sacrifice a fixed amount of real value with
/// every pool they bootstrap, in addition to the `VIRTUAL_SHARES`/`VIRTUAL_ASSETS`
/// offset in `math.rs` (defense-in-depth, not a substitute for it — the offset
/// bounds the COST of each donate-then-accrue round; the dead-share floor bounds
/// how cheaply a genesis position can be established in the first place).
/// Value chosen to match collateral tokens with 6-9 decimals (SPL norm, e.g.
/// USDC=6, SOL=9) without materially raising the practical minimum pool size.
pub const MINIMUM_LIQUIDITY: u64 = 1_000;

/// R-1 floor flag: the senior sub-pool supply holds a MINIMUM_LIQUIDITY dead floor.
pub const FLOOR_SENIOR: u8 = 0x01;
/// R-1 floor flag: `junior_total_lp` holds a MINIMUM_LIQUIDITY dead floor.
pub const FLOOR_JUNIOR: u8 = 0x02;

/// Stake pool state — one per slab (market).
/// PDA seeds: [b"stake_pool", slab_pubkey]
///
/// This PDA serves dual purpose:
/// 1. Holds the pool state (deposits, LP supply, config)
/// 2. Its pubkey becomes the ADMIN of the wrapper slab (via TransferAdmin)
///
/// The wrapper reads header.admin to authorize admin operations.
/// Since header.admin == this PDA's pubkey, the stake program can
/// invoke_signed any admin instruction on the wrapper.
#[derive(Debug, Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct StakePool {
    /// Whether the pool is initialized (1 = yes, 0 = no)
    pub is_initialized: u8,

    /// Bump seed for the pool PDA
    pub bump: u8,

    /// Bump seed for the vault authority PDA
    pub vault_authority_bump: u8,

    /// Whether wrapper admin has been transferred to this PDA (1 = yes)
    pub admin_transferred: u8,

    /// Padding for alignment
    pub _padding: [u8; 4],

    /// The slab (market) this pool manages
    pub slab: [u8; 32],

    /// Pool creator/admin (can update config, trigger admin CPI)
    pub admin: [u8; 32],

    /// Collateral mint (must match slab's collateral mint)
    pub collateral_mint: [u8; 32],

    /// LP token mint (owned by vault_authority PDA)
    pub lp_mint: [u8; 32],

    /// Vault holding deposited collateral buffer (owned by vault_authority PDA)
    /// Users deposit here; FlushToInsurance moves funds to wrapper insurance
    pub vault: [u8; 32],

    /// Total collateral deposited by users (lifetime, in base token units)
    pub total_deposited: u64,

    /// Total LP tokens in circulation
    pub total_lp_supply: u64,

    /// Cooldown period in slots before withdrawal is allowed
    pub cooldown_slots: u64,

    /// Maximum total deposit cap (0 = uncapped)
    pub deposit_cap: u64,

    /// Total collateral flushed to percolator insurance fund via CPI
    /// Tracks how much has been moved from stake vault → wrapper insurance
    pub total_flushed: u64,

    /// Total collateral returned from insurance (via WithdrawInsurance after resolution)
    pub total_returned: u64,

    /// Total withdrawn by users (lifetime, in base token units)
    pub total_withdrawn: u64,

    /// Percolator wrapper program ID (for CPI)
    pub percolator_program: [u8; 32],

    // ========================================
    // PERC-272: LP Vault Fee Yield & OI Cap
    // ========================================
    /// Total trading fees earned by this vault (accrued from percolator engine).
    /// Increases pool value — LP share price appreciates as fees accrue.
    pub total_fees_earned: u64,

    /// Last slot when fees were accrued. Currently informational only —
    /// no rate-limiting enforced (AccrueFees is idempotent via balance delta).
    /// Reserved for future slot-based rate limiting if needed.
    pub last_fee_accrual_slot: u64,

    /// #290 fee-attribution cursor (mode-0 pools only). Offset 272, same bytes as
    /// the field formerly named `last_vault_snapshot`.
    ///
    /// The cumulative number of atoms of the wrapper's tag-87 insurance-leg payouts
    /// (`WrapperConfigV16::insurance_reserve_withdrawn_atoms`) that this pool has
    /// already booked into `total_fees_earned`. A mode-0 accrual books at most
    /// `wrapper_counter - mode0_fees_attributed` of vault surplus, so a raw SPL
    /// donation, which advances no wrapper counter, can never be booked as fees.
    ///
    /// Meaningful only once `fee_attribution_armed()` is set (`_reserved[60]`).
    /// Before #290 these bytes held a write-only vault-balance snapshot (#255: read by
    /// no accounting path), so an un-armed pool's value is ignored and replaced on
    /// the first attributed accrual. See `processor::accrue_fees_inner`.
    pub mode0_fees_attributed: u64,

    /// Pool mode: 0 = insurance LP (legacy), 1 = trading LP vault (PERC-272)
    /// Trading LP vault earns trading fees and gates OI.
    pub pool_mode: u8,

    /// Padding for alignment
    pub _mode_padding: [u8; 7],

    /// Two-step admin rotation (v2): the proposed next admin. Zero = no pending
    /// proposal. ProposeAdmin (current admin signs) sets it; AcceptAdmin
    /// (pending_admin signs) consumes it (admin = pending_admin; pending = 0).
    /// Proposing zero cancels an outstanding proposal.
    ///
    /// This is a real struct field (offset 288), NOT carved from `_reserved`:
    /// only 13 bytes [51..64] were free there, < 32. Adding it grows
    /// STAKE_POOL_SIZE 352 -> 384 and is why CURRENT_VERSION bumps 1 -> 2.
    /// Fresh-start cutover: no v1 pools exist, so no migration is needed.
    pub pending_admin: [u8; 32],

    /// Reserved for future use
    pub _reserved: [u8; 64],

    /// H-1 re-review fix: cumulative collateral actually recovered from the
    /// WRAPPER via the tag-57 `WithdrawInsuranceAsset` CPI in
    /// `process_recover_flushed_insurance` — the ONLY mechanism that pulls
    /// flushed insurance back out of the wrapper. Incremented exclusively at
    /// that one CPI success site.
    ///
    /// This is deliberately a SEPARATE counter from `total_returned`, which is
    /// also bumped by two mechanisms that do NOT recover funds from the
    /// wrapper: `process_return_insurance` (tag 10, the admin's own wallet
    /// tokens transferred into `pool.vault` — no wrapper CPI) and the #161
    /// last-junior-exit phantom write-off (`realized_junior_loss`, zero token
    /// movement). Gating market-resolution on `total_returned` therefore let
    /// an admin satisfy the H-1 gate via `ReturnInsurance` alone while leaving
    /// flushed capital permanently stranded in the wrapper post-resolution
    /// (tag 57 rejects with EngineLockActive once the market is no longer
    /// mode 0). The resolve-gate in `process_admin_resolve_market` and
    /// `process_set_market_resolved` must compare `total_flushed` against
    /// THIS counter, not `total_returned`.
    ///
    /// Real struct field (offset 384), NOT carved from `_reserved`: every byte
    /// of `_reserved`'s 64 bytes is already claimed by PERC-303 tranche state,
    /// PERC-313 HWM state, and the #242 cooldown-timelock fields, leaving no
    /// contiguous 8-byte gap for a u64. Adding it grows STAKE_POOL_SIZE
    /// 384 -> 392 and is why CURRENT_VERSION bumps 2 -> 3. Fresh-start
    /// cutover: pools are being re-seeded, so no on-chain migration path is
    /// needed — SDK decoders must add this field for version-3 pools.
    pub total_recovered_from_wrapper: u64,

    /// #242 timelock (v4): the `cooldown_slots` INCREASE awaiting commit.
    /// Meaningful only while `cooldown_proposed_at_slot != 0`.
    ///
    /// Real struct field (offset 392), NOT carved from `_reserved`. The original
    /// #242 packing put this at `_reserved[10..18]`, whose comment claimed
    /// `[10..32]` was "previously-free" — but PERC-313 HWM already owns that
    /// entire range (`hwm_enabled` at [10], `hwm_floor_bps` at [11..13],
    /// `epoch_high_water_tvl` at [16..24], `hwm_last_epoch` at [24..32]). The two
    /// features therefore aliased each other on the DEPLOYED v3 program: proposing
    /// a cooldown flipped `hwm_enabled` off and rewrote `hwm_floor_bps`, and an HWM
    /// refresh rewrote the proposal slot — the latter reading as a long-elapsed
    /// timelock, i.e. a bypass of the very delay that protects stakers from the
    /// admin. See `tests/poc_cooldown_timelock_hwm_overlap.rs`.
    pub pending_cooldown_slots: u64,

    /// #242 timelock (v4): the slot at which the pending cooldown increase was
    /// proposed. `0` = no active proposal (the sentinel; a live slot is never 0).
    /// Real struct field (offset 400) — see [`StakePool::pending_cooldown_slots`]
    /// for why these are no longer packed into `_reserved`.
    pub cooldown_proposed_at_slot: u64,

    // ════════════════════════════════════════════════════════════════
    // v5 (Phase 4 item 6, 2026-10-05): staking as real first-loss insurance.
    //
    // APPENDED real fields (408..480), NOT carved from `_reserved`: every byte of
    // `_reserved[64]` is already owned (discriminator/version, PERC-303 tranche
    // state, PERC-313 HWM, #290 attribution flag). The design note's v5 map put
    // these in `_reserved[0..64]`, which would have repeated the #242/PERC-313
    // aliasing bug (see `tests/poc_cooldown_timelock_hwm_overlap.rs`).
    // ════════════════════════════════════════════════════════════════
    /// 0 = legacy (pre-v5, never created by this build), 1 = FIRST_LOSS (stake is
    /// deployed into the market's insurance and absorbs losses pro rata through the
    /// wrapper's `InsuranceUnitsV20`; earns the 16% insurance fee leg), 2 = FEE_ONLY
    /// (never deployed; earns nothing: the wrapper pays tag 87 to first-loss pools only).
    pub risk_mode: u8, // 408
    /// The consent version a first-loss deposit must carry (`RISK_TEXT_V*` in the
    /// app: the version of the one-paragraph risk text the staker signs over).
    pub consent_version: u8, // 409
    /// Share of pool value kept deployed in the wrapper's insurance (bps, <= 8,000).
    pub deploy_target_bps: u16, // 410..412
    /// Share of pool value kept liquid in the vault by a sync top-up (bps).
    pub liquid_buffer_bps: u16, // 412..414
    /// No sync while |deployed - target| <= hysteresis (bps of pool value).
    pub hysteresis_bps: u16, // 414..416
    /// Slot of the last `SyncInsuranceDeployment` (rate limit).
    pub last_sync_slot: u64, // 416..424
    /// Proposed `deploy_target_bps` awaiting commit (meaningful while
    /// `pending_target_slot != 0`).
    pub pending_target_bps: u64, // 424..432
    /// Slot of the pending proposal; 0 = none.
    pub pending_target_slot: u64, // 432..440
    /// Minimum slots between two syncs.
    pub sync_cooldown_slots: u64, // 440..448
    /// S1 (builds before the close-out rule): creator-class insurance value the wrapper paid
    /// into this vault at terminal that was forwarded to `admin` in full. The close-out rule no
    /// longer advances it (it forwards through bytes 464..472 and caps the creator at the seed);
    /// it is still counted in `creator_total_forwarded_atoms`. Never decreases.
    pub creator_forwarded_atoms: u64, // 448..456
    pub _v5_reserved: [u8; 24], // 456..480
}

/// Size of StakePool in bytes
pub const STAKE_POOL_SIZE: usize = core::mem::size_of::<StakePool>();

// ════════════════════════════════════════════════════════════════════════════
// CROSS-PROGRAM LAYOUT CONTRACT (O5) — DO NOT WEAKEN
//
// The percolator wrapper does NOT link this crate. Its tag-87 handler
// (`WithdrawInsuranceReserveToStake`) validates a `StakePool` account by
// reading RAW BYTES at hardcoded offsets, mirrored in
// `percolator-prog/src/v16_program.rs` as `constants::STAKE_POOL_OFF_*`.
// Those offsets decide WHERE TAG-87 FUNDS LAND.
//
// A total-size assertion alone (`test_stake_pool_size`, 392) is NOT enough:
// ANY same-size field reorder — swapping `vault` with `collateral_mint`, say —
// keeps the size at 392, passes every test in BOTH repos, and silently
// redirects the insurance-reserve payout to an attacker-chosen token account.
//
// These const assertions pin every offset the wrapper depends on, so a reorder
// is a COMPILE ERROR in the program that owns the struct — the only place that
// can notice. If one of these fires, you must update
// `percolator-prog/src/v16_program.rs::constants::STAKE_POOL_OFF_*` in the
// SAME change, and re-deploy both programs together.
// ════════════════════════════════════════════════════════════════════════════
const _: () = {
    use core::mem::offset_of;
    // STAKE_POOL_OFF_IS_INITIALIZED — pool must be live (byte == 1).
    assert!(offset_of!(StakePool, is_initialized) == 0);
    // STAKE_POOL_OFF_SLAB — the wrapper market this pool is bound to.
    assert!(offset_of!(StakePool, slab) == 8);
    // STAKE_POOL_OFF_VAULT — THE DESTINATION. The only legal tag-87 sink.
    assert!(offset_of!(StakePool, vault) == 136);
    // STAKE_POOL_OFF_PERCOLATOR_PROGRAM — the wrapper this pool CPIs.
    assert!(offset_of!(StakePool, percolator_program) == 224);
    // STAKE_POOL_OFF_MODE — 0 = insurance-LP, the only mode owed this leg.
    assert!(offset_of!(StakePool, pool_mode) == 280);
    // The wrapper reads the discriminator at 320 and the version at 328. Both
    // are carved out of `_reserved` (see the PERC-303 layout map below):
    // `_reserved[0..8]` = discriminator, `_reserved[8]` = version. Pin the base
    // AND the derived offsets so recarving `_reserved` also trips this.
    assert!(offset_of!(StakePool, _reserved) == 320);
    assert!(offset_of!(StakePool, _reserved) + 8 == 328);
    // Total size — the wrapper's `STAKE_POOL_LEN` minimum-length gate.
    //
    // v4 grows this 392 -> 408 by APPENDING the two #242 timelock fields after
    // `total_recovered_from_wrapper` (384). Every offset the wrapper reads is
    // <= 328 and therefore unmoved, and its gate is `data.len() < STAKE_POOL_LEN`
    // — a minimum — so a 408-byte account still passes it.
    //
    // BUT the wrapper also checks the version byte EXACTLY
    // (`percolator-prog/src/v16_program.rs`: `STAKE_POOL_VERSION: u8 = 3`,
    // `data[STAKE_POOL_OFF_VERSION] != STAKE_POOL_VERSION` -> InvalidInstruction).
    // Shipping v4 therefore REQUIRES a coordinated wrapper bump to
    // STAKE_POOL_VERSION = 4 / STAKE_POOL_LEN = 408 and a wrapper redeploy, or
    // tag-87 stops paying the insurance fee leg to every stake pool.
    // v5 appends 72 bytes (408 -> 480). The wrapper reads `risk_mode` at 408 to pay the
    // tag-87 insurance fee leg to FIRST_LOSS pools only, and checks VERSION == 5 and
    // LEN >= 480 (`percolator-prog` `constants::STAKE_POOL_*`). Deploy together.
    assert!(offset_of!(StakePool, risk_mode) == 408);
    assert!(offset_of!(StakePool, deploy_target_bps) == 410);
    assert!(offset_of!(StakePool, last_sync_slot) == 416);
    assert!(offset_of!(StakePool, creator_forwarded_atoms) == 448);
    assert!(STAKE_POOL_SIZE == 480);
};

// ════════════════════════════════════════════════════════════════════════════
// v5 (Phase 4 item 6) risk modes, consent and deployment bounds.
// ════════════════════════════════════════════════════════════════════════════
pub const RISK_MODE_LEGACY: u8 = 0;
pub const RISK_MODE_FIRST_LOSS: u8 = 1;
pub const RISK_MODE_FEE_ONLY: u8 = 2;
/// Version of the first-loss risk text a depositor signs over (the app shows it and
/// passes this byte; a mismatch is refused with `ConsentRequired`). Bumping it is a
/// program upgrade, so a staker always consents to the text the program enforces.
///
/// Version 2 (security review 2026-10-05, W-2 / S-4 / S-5). The text MUST say, in substance:
/// * Up to `deploy_target_bps` of the pool (the target signed in the consent, including a
///   pending raise) is deployed into the market's insurance fund and absorbs trading losses pro
///   rata with every other insurance unit (stake and creator class alike).
/// * The insurance backstop (wrapper tag 111, G9) can lend insurance to the market's vault LP
///   once its Earn seniors are exhausted, **up to the seniors' own loss that is still
///   outstanding**, and never more than 50% of the fund (at most 20% per ~day). It is announced on
///   chain at least 9,000 slots (~1 hour) before it can execute. On mainnet builds it runs only
///   on a market priced by an external oracle (an authenticated Hybrid whose legs are Chainlink
///   or allowlisted Switchboard feeds); on devnet any market can use it for testing. The loan is
///   repaid first from any vault-LP recovery, but repayment is not guaranteed.
/// * Withdrawals are paid only from the liquid part of the pool, first come first served; the
///   deployed part returns over successive syncs while the market is healthy.
pub const CONSENT_VERSION_FIRST_LOSS: u8 = 2;

/// S-5: the 7 consent bytes a FIRST_LOSS `Deposit` appends after the amount:
/// `[version u8][target_bps u16][buffer_bps u16][hysteresis_bps u16]` (little endian), with the
/// CURRENT version. `target_bps` is the larger of the committed and a pending target.
pub fn deposit_consent_bytes(target_bps: u16, buffer_bps: u16, hysteresis_bps: u16) -> [u8; 7] {
    let (t, b, h) = (
        target_bps.to_le_bytes(),
        buffer_bps.to_le_bytes(),
        hysteresis_bps.to_le_bytes(),
    );
    [CONSENT_VERSION_FIRST_LOSS, t[0], t[1], b[0], b[1], h[0], h[1]]
}
/// Protocol bounds and defaults (founder decision 5: target 50%, buffer 30%).
pub const DEPLOY_TARGET_MAX_BPS: u16 = 8_000;
pub const DEPLOY_TARGET_DEFAULT_BPS: u16 = 5_000;
pub const LIQUID_BUFFER_DEFAULT_BPS: u16 = 3_000;
pub const HYSTERESIS_DEFAULT_BPS: u16 = 500;
pub const HYSTERESIS_MAX_BPS: u16 = 2_000;
/// One sync per 150 slots (~1 minute) by default.
pub const SYNC_COOLDOWN_DEFAULT_SLOTS: u64 = 150;
/// D8 / stake #318 (M-3), MATURITY GATE: LP minted fewer than this many slots before the wrapper
/// market's terminal (`resolved_slot`) does not share in the close-out surplus: at withdrawal it
/// is paid at most the collateral it cost (`math::maturity_haircut`).
///
/// 150 slots (~1 minute) on purpose. It equals the protocol's standard stake cooldown (D7 / D22
/// enforce >= 150 at the vault-LP bind; clients already use 150) and `SYNC_COOLDOWN_DEFAULT_SLOTS`,
/// so a staker who has been in the pool for one cooldown is mature: the gate bites a deposit
/// placed inside the last cooldown before a resolve, which is exactly the JIT window (the stake
/// cooldown of 5 slots some devnet pools use "enables JIT staking", D7). One exception: the young
/// record is a single bucket that every deposit less than this many slots after the previous one
/// joins and re-stamps (`StakeDeposit::record_young_mint`), so a staker who deposits more often
/// than every 150 slots, up to the last cooldown before a resolve, has the whole chain capped at
/// cost. It is deliberately SHORT (the memo's word): mark-to-close pricing already makes
/// the deposit fair, so the gate is only the backstop for a growth that the pre-terminal reading
/// under-estimated; a long gate would only lock out honest late stakers from the close-out they
/// legitimately funded. A pool-config value would let the creator (who is the admin and times
/// the resolve) shorten it, so it is a program constant.
pub const MATURITY_GATE_SLOTS: u64 = 150;
/// S-6 (security review 2026-10-05): a deploy-target change commits no earlier than this many
/// slots (~1 day) after its proposal, whatever the creator-chosen pool cooldown (min 1 slot):
/// the stakers' exit window is a protocol constant.
pub const DEPLOY_TARGET_TIMELOCK_MIN_SLOTS: u64 = 216_000;
/// S-6: `_v5_reserved[0]` (byte 456) = 1 while the pending target was proposed by the protocol
/// authority (an admin proposal may not overwrite it).
pub const V5_RESERVED_IDX_PENDING_BY_PROTOCOL: usize = 0;
/// CLOSE-OUT RULE (2026-10-14, every v5 mode): `_v5_reserved[1..8]` (bytes 457..464, LE u56) =
/// the creator's insurance seed: the market's engine insurance balance when the pool took
/// custody of it (`BindInsuranceAuthority`, tag 19; FIRST_LOSS and FEE_ONLY alike). Meaningful
/// only when [`CLOSEOUT_FLAG_SEED_RECORDED`] is set; a pool bound before this build has no
/// record and is treated as seed 0 (the creator is owed nothing from the fund; nothing is ever
/// paid to the creator on a guess). Only 7 bytes are free here, so the record saturates at
/// [`CREATOR_SEED_MAX`] (2^56 - 1 atoms; a larger seed under-records, never in the creator's
/// favour).
pub const V5_RESERVED_CREATOR_SEED: core::ops::Range<usize> = 1..8;
/// Largest value the 7-byte seed record holds.
pub const CREATOR_SEED_MAX: u64 = (1u64 << 56) - 1;
/// CLOSE-OUT RULE: `_reserved[13]` (byte 333; the HWM map's spare padding 13..16, never written
/// by any earlier build) = close-out flags.
pub const RESERVED_IDX_CLOSEOUT_FLAGS: usize = 13;
/// Bit 0 of the close-out flags: the seed at 457..464 was recorded by a close-out-rule bind.
pub const CLOSEOUT_FLAG_SEED_RECORDED: u8 = 1;
/// CLOSE-OUT RULE: `_mode_padding[0..7]` (bytes 281..288, LE u56; never written by any earlier
/// build, ignored by the wrapper, which reads byte 280 only) = the terminal surplus that no
/// real staker can own and that is not the creator's (the zero-real-stakers case): left
/// UNBOOKED in `pool.vault` and recorded here as unclaimed. A level, rewritten by every terminal
/// settlement: `vault balance - booked pool value` after it. A full u64: the low 7 bytes here,
/// the high byte at [`RESERVED_IDX_UNCLAIMED_HI`] (exact to the atom, no saturation).
pub const MODE_PADDING_TERMINAL_UNCLAIMED: core::ops::Range<usize> = 0..7;
/// CLOSE-OUT RULE: `_reserved[14]` (byte 334, HWM-map spare padding, never written before) = the
/// high byte of the unclaimed record.
pub const RESERVED_IDX_UNCLAIMED_HI: usize = 14;
/// S1 / CLOSE-OUT RULE: `_v5_reserved[8..16]` (bytes 464..472, LE u64) = cumulative atoms of
/// terminal vault surplus forwarded to the creator (`pool.admin`). Since the close-out rule this
/// is the ONLY counter a forward advances (the creator's seed return,
/// `StakePool::closeout_creator_share`); `creator_forwarded_atoms` (448) is kept as the
/// cursor earlier builds wrote and is counted in `creator_total_forwarded_atoms`. Never
/// decreases.
pub const V5_RESERVED_CREATOR_SURPLUS_FORWARDED: core::ops::Range<usize> = 8..16;
/// S2 (2026-10-14): `_v5_reserved[16..24]` (bytes 472..480, LE u64) = wrapper fee payouts a
/// FIRST_LOSS pool received while it had no real staker (consumed unbooked by `AccrueFees`, so a
/// later depositor is not priced with them). INFORMATIONAL since the close-out rule: the atoms
/// stay unbooked in the vault until the close, where they are part of the surplus that goes to
/// the stakers (or is recorded unclaimed) and are NEVER paid to the creator beyond the seed.
/// Raised by the S2 branch of the fee accrual; no longer lowered.
pub const V5_RESERVED_S2_BACKLOG_OWED: core::ops::Range<usize> = 16..24;

// ════════════════════════════════════════════════════════════════════════════
// v5 CROSS-PROGRAM LAYOUT CONTRACT: the wrapper's `InsuranceUnitsV20`
// (`percolator-prog` `state::InsuranceUnitsV20`, PDA `["ins_units", market]`
// under the wrapper, header kind 13, record version 1, 16 + 192 bytes; 160..192 are the
// wrapper's G9 proposal / epoch fields, which stake does not read).
// Mirrored here byte for byte; `tests/v5_wrapper_ins_units_pin.rs` pins them
// against the wrapper crate's own const asserts by value. Deploy together.
// ════════════════════════════════════════════════════════════════════════════
pub const WRAPPER_INS_UNITS_SEED: &[u8] = b"ins_units";
pub const WRAPPER_KIND_INSURANCE_UNITS: u8 = 13;
pub const WRAPPER_INS_UNITS_LEN: usize = WRAPPER_HEADER_LEN + 192;
pub const WRAPPER_INS_UNITS_OFF_MARKET: usize = WRAPPER_HEADER_LEN;
pub const WRAPPER_INS_UNITS_OFF_UNITS_TOTAL: usize = WRAPPER_HEADER_LEN + 32;
pub const WRAPPER_INS_UNITS_OFF_UNITS_STAKE: usize = WRAPPER_HEADER_LEN + 48;
pub const WRAPPER_INS_UNITS_OFF_UNITS_CREATOR: usize = WRAPPER_HEADER_LEN + 64;
pub const WRAPPER_INS_UNITS_OFF_RECEIVABLE: usize = WRAPPER_HEADER_LEN + 80;
pub const WRAPPER_INS_UNITS_OFF_SNAP_MINT: usize = WRAPPER_HEADER_LEN + 96;
pub const WRAPPER_INS_UNITS_OFF_SNAP_FREE: usize = WRAPPER_HEADER_LEN + 112;
pub const WRAPPER_INS_UNITS_OFF_SNAP_SLOT: usize = WRAPPER_HEADER_LEN + 128;
pub const WRAPPER_INS_UNITS_OFF_VERSION: usize = WRAPPER_HEADER_LEN + 136;
pub const WRAPPER_INS_UNITS_OFF_CREATOR_PAID: usize = WRAPPER_HEADER_LEN + 144;
pub const WRAPPER_INS_UNITS_VERSION: u8 = 1;

/// The wrapper's unit ledger as stake v5 reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrapperInsUnits {
    pub units_total: u128,
    pub units_stake: u128,
    pub units_creator: u128,
    pub backstop_receivable: u128,
    pub snap_mint: u128,
    pub snap_free: u128,
    pub snap_slot: u64,
    pub creator_paid_to_stake: u128,
}

fn rd_u128(d: &[u8], off: usize) -> Option<u128> {
    Some(u128::from_le_bytes(d.get(off..off + 16)?.try_into().ok()?))
}

/// Parse a wrapper `InsuranceUnitsV20` account's RAW bytes. The caller has already
/// checked the account's OWNER (== pool.percolator_program) and ADDRESS (the PDA);
/// this checks the header (magic, kind), the record version, the bound market and
/// the class invariant `units_total == units_stake + units_creator`. `None` = fail
/// closed (wrong layout, wrong market, or a corrupt record).
pub fn read_wrapper_ins_units(data: &[u8], market: &[u8; 32]) -> Option<WrapperInsUnits> {
    if data.len() < WRAPPER_INS_UNITS_LEN {
        return None;
    }
    if u64::from_le_bytes(data.get(0..8)?.try_into().ok()?) != WRAPPER_MAGIC
        || *data.get(WRAPPER_OFF_KIND)? != WRAPPER_KIND_INSURANCE_UNITS
        || *data.get(WRAPPER_INS_UNITS_OFF_VERSION)? != WRAPPER_INS_UNITS_VERSION
        || data.get(WRAPPER_INS_UNITS_OFF_MARKET..WRAPPER_INS_UNITS_OFF_MARKET + 32)? != market
    {
        return None;
    }
    let u = WrapperInsUnits {
        units_total: rd_u128(data, WRAPPER_INS_UNITS_OFF_UNITS_TOTAL)?,
        units_stake: rd_u128(data, WRAPPER_INS_UNITS_OFF_UNITS_STAKE)?,
        units_creator: rd_u128(data, WRAPPER_INS_UNITS_OFF_UNITS_CREATOR)?,
        backstop_receivable: rd_u128(data, WRAPPER_INS_UNITS_OFF_RECEIVABLE)?,
        snap_mint: rd_u128(data, WRAPPER_INS_UNITS_OFF_SNAP_MINT)?,
        snap_free: rd_u128(data, WRAPPER_INS_UNITS_OFF_SNAP_FREE)?,
        snap_slot: u64::from_le_bytes(
            data.get(WRAPPER_INS_UNITS_OFF_SNAP_SLOT..WRAPPER_INS_UNITS_OFF_SNAP_SLOT + 8)?
                .try_into()
                .ok()?,
        ),
        creator_paid_to_stake: rd_u128(data, WRAPPER_INS_UNITS_OFF_CREATOR_PAID)?,
    };
    if u.units_stake.checked_add(u.units_creator)? != u.units_total {
        return None;
    }
    Some(u)
}

/// Derive the wrapper's `InsuranceUnitsV20` PDA for `slab` under `wrapper`.
pub fn derive_wrapper_ins_units(wrapper: &Pubkey, slab: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[WRAPPER_INS_UNITS_SEED, slab.as_ref()], wrapper)
}

/// Per-depositor state — tracks cooldown and LP amount per user.
/// PDA seeds: [b"stake_deposit", pool_pda, user_pubkey]
#[derive(Debug, Clone, Copy, Pod, Zeroable)]
#[repr(C)]
pub struct StakeDeposit {
    /// Whether this record is initialized
    pub is_initialized: u8,

    /// Bump seed for the deposit PDA
    pub bump: u8,

    /// Padding
    pub _padding: [u8; 6],

    /// The stake pool this deposit belongs to
    pub pool: [u8; 32],

    /// The user who deposited
    pub user: [u8; 32],

    /// Slot of last deposit (cooldown starts from here)
    pub last_deposit_slot: u64,

    /// Total LP tokens held by this user (tracked for cooldown enforcement)
    pub lp_amount: u64,

    /// Reserved for future use
    pub _reserved: [u8; 64],
}

/// Size of StakeDeposit in bytes
pub const STAKE_DEPOSIT_SIZE: usize = core::mem::size_of::<StakeDeposit>();

impl StakeDeposit {
    /// Set discriminator in first 8 bytes of _reserved. Call on init.
    pub fn set_discriminator(&mut self) {
        self._reserved[..8].copy_from_slice(&STAKE_DEPOSIT_DISCRIMINATOR);
    }

    /// Validate discriminator. Only accepts the correct discriminator bytes.
    ///
    /// FINDING-10: The zeroed-data branch was removed. Accepting all-zero discriminators
    /// allows uninitialized or zeroed accounts to pass validation, enabling an attacker to
    /// pass a freshly-allocated account as a valid deposit record. All real StakeDeposit
    /// accounts must have been initialized via set_discriminator() and will have the correct
    /// STAKE_DEPOSIT_DISCRIMINATOR bytes set.
    pub fn validate_discriminator(&self) -> bool {
        let disc = &self._reserved[..8];
        disc == STAKE_DEPOSIT_DISCRIMINATOR
    }

    // L-3: Named tranche-flag accessor. The junior flag occupies _reserved[8]
    // (bytes [0..8] are the discriminator). Using a named method rather than a
    // raw index means any future _reserved layout change surfaces at compile time
    // instead of silently corrupting tranche isolation.

    /// D8 maturity gate: the YOUNG tranche of this deposit record, `_reserved[16..40]`
    /// (`young_lp`, `young_cost`, `young_slot`, LE u64 each; the record size is unchanged):
    /// LP minted by the most recent run of deposits, each less than `MATURITY_GATE_SLOTS` after
    /// the one before it (so the run can be longer than that), and the collateral they cost.
    /// `young_slot` is the last deposit's slot. Everything else in `lp_amount` is mature.
    pub fn young_lp(&self) -> u64 {
        u64::from_le_bytes(self._reserved[16..24].try_into().unwrap())
    }
    pub fn young_cost(&self) -> u64 {
        u64::from_le_bytes(self._reserved[24..32].try_into().unwrap())
    }
    pub fn young_slot(&self) -> u64 {
        u64::from_le_bytes(self._reserved[32..40].try_into().unwrap())
    }
    pub fn set_young(&mut self, lp: u64, cost: u64, slot: u64) {
        self._reserved[16..24].copy_from_slice(&lp.to_le_bytes());
        self._reserved[24..32].copy_from_slice(&cost.to_le_bytes());
        self._reserved[32..40].copy_from_slice(&slot.to_le_bytes());
    }
    /// A deposit at `slot` minted `lp` for `cost`: it joins the young tranche if that tranche is
    /// itself still young at `slot`, else it replaces it (the older tranche has matured).
    /// `None` on overflow (fail closed).
    pub fn record_young_mint(&mut self, slot: u64, lp: u64, cost: u64) -> Option<()> {
        let (new_lp, new_cost) = if self.young_lp() != 0
            && slot.saturating_sub(self.young_slot()) < MATURITY_GATE_SLOTS
        {
            (self.young_lp().checked_add(lp)?, self.young_cost().checked_add(cost)?)
        } else {
            (lp, cost)
        };
        self.set_young(new_lp, new_cost, slot);
        Some(())
    }

    /// Whether this deposit belongs to the junior tranche.
    pub fn is_junior_deposit(&self) -> bool {
        self._reserved[8] == 1
    }

    /// Set or clear the junior-tranche flag.
    pub fn set_junior_deposit(&mut self, v: bool) {
        self._reserved[8] = if v { 1 } else { 0 };
    }
}

impl StakePool {
    pub fn slab_pubkey(&self) -> Pubkey {
        Pubkey::new_from_array(self.slab)
    }

    pub fn admin_pubkey(&self) -> Pubkey {
        Pubkey::new_from_array(self.admin)
    }

    pub fn collateral_mint_pubkey(&self) -> Pubkey {
        Pubkey::new_from_array(self.collateral_mint)
    }

    pub fn lp_mint_pubkey(&self) -> Pubkey {
        Pubkey::new_from_array(self.lp_mint)
    }

    pub fn vault_pubkey(&self) -> Pubkey {
        Pubkey::new_from_array(self.vault)
    }

    pub fn percolator_program_pubkey(&self) -> Pubkey {
        Pubkey::new_from_array(self.percolator_program)
    }

    /// The pending (proposed) admin for the two-step rotation, or None if no
    /// proposal is outstanding (pending_admin == zero).
    pub fn pending_admin_pubkey(&self) -> Option<Pubkey> {
        if self.pending_admin == [0u8; 32] {
            None
        } else {
            Some(Pubkey::new_from_array(self.pending_admin))
        }
    }

    // ════════════════════════════════════════════════════════════
    // PERC-303: Senior/Junior LP Tranche Accessors
    // Layout in _reserved:
    //   [0..8]   = discriminator (SPOOL_V1)
    //   [8]      = version
    //   [9]      = market_resolved (0=active, 1=resolved)
    //   [10..32] = reserved for PERC-313 HWM
    //   [32]     = tranche_enabled (0=disabled, 1=enabled)
    //   [33..41] = junior_balance: u64 (LE)
    //   [41..49] = junior_total_lp: u64 (LE)
    //   [49..51] = junior_fee_mult_bps: u16 (LE, default 20000 = 2x)
    //   [51..59] = realized_junior_loss: u64 (LE)
    //   [59]     = asset_admin_burned (0=false, 1=true)
    //   [60]     = fee_attribution_armed (#290; 0=legacy, 1=armed)
    //   [61]     = dead-share floor flags (R-1; bit0 senior, bit1 junior; 0=legacy)
    //   [62..64] = free
    // ════════════════════════════════════════════════════════════

    /// Whether the market has been resolved (blocks new deposits).
    /// Stored at _reserved[9] to avoid conflicting with the discriminator at [0..8].
    pub fn market_resolved(&self) -> bool {
        self._reserved[9] != 0
    }

    /// Set the market resolved flag.
    pub fn set_market_resolved(&mut self, resolved: bool) {
        self._reserved[9] = if resolved { 1 } else { 0 };
    }

    /// Whether senior/junior tranches are enabled on this pool.
    pub fn tranche_enabled(&self) -> bool {
        self._reserved[32] == 1
    }

    /// Set tranche enabled flag.
    pub fn set_tranche_enabled(&mut self, enabled: bool) {
        self._reserved[32] = if enabled { 1 } else { 0 };
    }

    /// Current junior tranche balance (collateral backing junior LP tokens).
    /// Safe read from _reserved[33..41] — panics only if array size changes structurally.
    pub fn junior_balance(&self) -> u64 {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self._reserved[33..41]);
        u64::from_le_bytes(bytes)
    }

    /// Set junior tranche balance.
    pub fn set_junior_balance(&mut self, val: u64) {
        self._reserved[33..41].copy_from_slice(&val.to_le_bytes());
    }

    /// Total junior LP tokens in circulation.
    /// Safe read from _reserved[41..49] — panics only if array size changes structurally.
    pub fn junior_total_lp(&self) -> u64 {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self._reserved[41..49]);
        u64::from_le_bytes(bytes)
    }

    /// Set junior total LP supply.
    pub fn set_junior_total_lp(&mut self, val: u64) {
        self._reserved[41..49].copy_from_slice(&val.to_le_bytes());
    }

    /// Junior fee multiplier in bps (20000 = 2x).
    /// Safe read from _reserved[49..51] — panics only if array size changes structurally.
    pub fn junior_fee_mult_bps(&self) -> u16 {
        let mut bytes = [0u8; 2];
        bytes.copy_from_slice(&self._reserved[49..51]);
        u16::from_le_bytes(bytes)
    }

    /// Set junior fee multiplier.
    pub fn set_junior_fee_mult_bps(&mut self, val: u16) {
        self._reserved[49..51].copy_from_slice(&val.to_le_bytes());
    }

    /// Derived: senior LP supply = total_lp_supply - junior_total_lp.
    /// Uses saturating_sub to handle accounting drift gracefully without panicking.
    /// If junior_total_lp exceeds total_lp_supply, returns 0 (senior has no LP).
    pub fn senior_total_lp(&self) -> u64 {
        self.total_lp_supply.saturating_sub(self.junior_total_lp())
    }

    /// Cumulative insurance loss that an exited junior tranche permanently REALIZED
    /// (issue #161). Stored at `_reserved[51..59]` (LE u64).
    ///
    /// When the LAST junior LP exits while a loss is outstanding, the loss it absorbed
    /// (`junior_balance − effective_junior_balance`) is forfeited: the junior took its
    /// marked-down payout and walked away, so a later `ReturnInsurance` of that portion
    /// must NOT flow to senior (which was protected). We settle that portion at exit
    /// (`total_returned += L`) so it leaves the recoverable-loss ledger, and record it
    /// here so `total_pool_value()` subtracts it — the recovered tokens then sit as DEAD
    /// (unclaimable) value rather than windfalling senior. Conservation: vault tokens ==
    /// junior_claims + senior_claims + realized_junior_loss(dead).
    pub fn realized_junior_loss(&self) -> u64 {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self._reserved[51..59]);
        u64::from_le_bytes(bytes)
    }

    /// Set the cumulative realized (forfeited) junior loss. See `realized_junior_loss`.
    pub fn set_realized_junior_loss(&mut self, val: u64) {
        self._reserved[51..59].copy_from_slice(&val.to_le_bytes());
    }

    /// Whether BurnAssetAdmin has completed for this pool's market.
    ///
    /// Once true, stake-side rotate escapes stay disabled so the wrapper roles
    /// cannot be moved back to an admin-controlled key after the final burn.
    pub fn asset_admin_burned(&self) -> bool {
        self._reserved[59] == 1
    }

    /// Set the BurnAssetAdmin completion flag. Stored at `_reserved[59]`.
    pub fn set_asset_admin_burned(&mut self, burned: bool) {
        self._reserved[59] = if burned { 1 } else { 0 };
    }

    /// #290: whether `mode0_fees_attributed` holds a live attribution cursor.
    /// Stored at `_reserved[60]`. Unset on every pool created before #290, whose
    /// offset-272 bytes still hold a stale vault-balance snapshot.
    pub fn fee_attribution_armed(&self) -> bool {
        self._reserved[60] == 1
    }

    /// Set the #290 fee-attribution armed flag. Stored at `_reserved[60]`.
    pub fn set_fee_attribution_armed(&mut self, armed: bool) {
        self._reserved[60] = if armed { 1 } else { 0 };
    }

    /// #242 timelock: the `cooldown_slots` INCREASE awaiting commit. Backed by the
    /// dedicated [`StakePool::pending_cooldown_slots`] field (v4); it previously
    /// aliased the PERC-313 HWM bytes at `_reserved[10..18]`. Meaningful only while
    /// `cooldown_proposed_at_slot() != 0`.
    pub fn pending_cooldown_slots(&self) -> u64 {
        self.pending_cooldown_slots
    }

    /// Set the pending cooldown-increase value. See [`pending_cooldown_slots`].
    pub fn set_pending_cooldown_slots(&mut self, val: u64) {
        self.pending_cooldown_slots = val;
    }

    /// #242 timelock: the slot at which the pending cooldown increase was proposed.
    /// `0` = no active proposal (the sentinel; a live mainnet slot is never 0). Backed
    /// by the dedicated [`StakePool::cooldown_proposed_at_slot`] field (v4); it
    /// previously aliased the PERC-313 HWM bytes at `_reserved[18..26]`.
    pub fn cooldown_proposed_at_slot(&self) -> u64 {
        self.cooldown_proposed_at_slot
    }

    /// Set the cooldown-increase proposal slot (`0` clears the proposal). See
    /// [`cooldown_proposed_at_slot`].
    pub fn set_cooldown_proposed_at_slot(&mut self, val: u64) {
        self.cooldown_proposed_at_slot = val;
    }

    // ════════════════════════════════════════════════════════════
    // R-1 (security review of b83ddf9, 2026-10-09): per-sub-pool dead-share floors.
    //
    // Since NEW-1 each sub-pool (senior, junior) locks its own MINIMUM_LIQUIDITY dead
    // shares on its first deposit, so a tranche pool can carry 0, 1 or 2 floors and
    // `total_lp_supply > MINIMUM_LIQUIDITY` no longer means "a real LP exists". The
    // floors are recorded exactly, at lock time, in `_reserved[61]`:
    //   bit0 (FLOOR_SENIOR) = senior supply (total - junior) holds MINIMUM_LIQUIDITY dead
    //   bit1 (FLOOR_JUNIOR) = junior_total_lp holds MINIMUM_LIQUIDITY dead
    // A non-tranche genesis sets FLOOR_SENIOR (that floor is the senior supply once
    // tranches are turned on). `0` with `total_lp_supply > 0` is a LEGACY pool (created
    // before this byte existed): it holds exactly one genesis floor in an unknown
    // sub-pool and keeps the pre-fix semantics (see `dead_lp`).
    // ════════════════════════════════════════════════════════════

    /// Raw R-1 floor flags (`_reserved[61]`).
    pub fn floor_flags(&self) -> u8 {
        self._reserved[61]
    }

    /// Record that the `junior` (or senior) sub-pool just locked its dead-share floor.
    /// Call exactly when `apply_minimum_liquidity_lock` locked (sub-pool supply was 0),
    /// BEFORE this deposit's supply increments. For a legacy pool (flags 0, supply > 0)
    /// the pre-fix code locked exactly one floor at pool genesis, and it cannot be in the
    /// sub-pool being locked now (that sub-pool's supply is 0 and dead shares are never
    /// burned), so it is recorded in the OTHER sub-pool — after which the pool is exact.
    pub fn record_floor_lock(&mut self, junior: bool) {
        let mut f = self._reserved[61];
        let (mine, other) = if junior {
            (FLOOR_JUNIOR, FLOOR_SENIOR)
        } else {
            (FLOOR_SENIOR, FLOOR_JUNIOR)
        };
        if f == 0 && self.total_lp_supply > 0 {
            f |= other;
        }
        f |= mine;
        self._reserved[61] = f;
    }

    /// Dead (never-minted, never-burnable) LP in each sub-pool: `Some((senior, junior))`,
    /// each `0` or `MINIMUM_LIQUIDITY`. `None` for a legacy pool (flags 0): one floor of
    /// `MINIMUM_LIQUIDITY` somewhere in `total_lp_supply` (or none if it is empty).
    pub fn dead_lp(&self) -> Option<(u64, u64)> {
        let f = self._reserved[61];
        if f == 0 {
            return None;
        }
        let d = |bit: u8| if f & bit != 0 { MINIMUM_LIQUIDITY } else { 0 };
        Some((d(FLOOR_SENIOR), d(FLOOR_JUNIOR)))
    }

    /// Real (SPL-minted, redeemable) senior LP: `senior_total_lp() - senior_dead`.
    /// Legacy pools: `senior_total_lp()` (pre-fix routing never excluded senior).
    pub fn real_senior_lp(&self) -> u64 {
        match self.dead_lp() {
            Some((sd, _)) => self.senior_total_lp().saturating_sub(sd),
            None => self.senior_total_lp(),
        }
    }

    /// Real junior LP: `junior_total_lp() - junior_dead`. Legacy pools:
    /// `junior_total_lp()` (pre-fix routing: any junior supply takes a fee share).
    pub fn real_junior_lp(&self) -> u64 {
        match self.dead_lp() {
            Some((_, jd)) => self.junior_total_lp().saturating_sub(jd),
            None => self.junior_total_lp(),
        }
    }

    /// Real LP across the whole pool: `total_lp_supply - senior_dead - junior_dead`.
    /// Legacy pools: `total_lp_supply - MINIMUM_LIQUIDITY` (saturating), i.e. exactly the
    /// pre-fix F3 rule. Non-tranche pools: `total_lp_supply - MINIMUM_LIQUIDITY` too
    /// (their single genesis floor is FLOOR_SENIOR), so they are unchanged.
    pub fn real_lp_supply(&self) -> u64 {
        match self.dead_lp() {
            Some((sd, jd)) => self.total_lp_supply.saturating_sub(sd).saturating_sub(jd),
            None => self.total_lp_supply.saturating_sub(MINIMUM_LIQUIDITY),
        }
    }

    /// F3 / R-1: the pool has at least one real LP share (`real_lp_supply() > 0`). The
    /// ONE gate for AccrueFees, the deposit/withdraw pre-accrue and F-9 recovery.
    pub fn has_real_lp_holders(&self) -> bool {
        self.real_lp_supply() > 0
    }

    /// Loss-adjusted junior tranche balance.
    ///
    /// `junior_balance()` (stored) grows monotonically with deposits and withdrawals
    /// but is NOT reduced when `total_flushed` increases (insurance loss).  Using the
    /// raw value prices new deposits against a stale, inflated sub-pool, causing new
    /// junior depositors to receive fewer LP tokens than their proportional share —
    /// effectively overcharging them when prior losses have already reduced pool value.
    ///
    /// This method applies `distribute_loss` to compute the amount of outstanding
    /// insurance losses that the junior tranche must absorb first, returning the
    /// true collateral backing junior LP tokens.
    pub fn effective_junior_balance(&self) -> u64 {
        let jb = self.junior_balance();
        // net_loss = total_flushed - total_returned (tokens sent to insurance but not yet returned)
        let net_loss = self.total_flushed.saturating_sub(self.total_returned);
        if net_loss == 0 {
            return jb;
        }
        // BUG-6: Must distribute loss against the GROSS (pre-loss) balances, not the
        // loss-adjusted pool value that total_pool_value() already returns.
        //
        // total_pool_value() = deposited - withdrawn - flushed + returned
        //                    = gross_pool - net_loss
        //
        // If we used total_pool_value() - jb as senior_bal here, the senior_bal would
        // already be net_loss lower than its true gross value.  Calling distribute_loss
        // with that deflated senior_bal causes junior to absorb MORE loss than it
        // should — i.e., the loss is applied twice against the junior side.
        //
        // Fix: derive gross balances as if no loss occurred yet, then apply the loss once.
        // gross_pool = total_deposited - total_withdrawn (the monotonic principal, no flush/return)
        let gross_pool = self.total_deposited.saturating_sub(self.total_withdrawn);
        // gross_senior = gross_pool - jb (the stored junior_balance() is the gross junior)
        let gross_senior = gross_pool.saturating_sub(jb);
        let (junior_loss, _) = crate::math::distribute_loss(jb, gross_senior, net_loss);
        jb.saturating_sub(junior_loss)
    }

    /// Derived: senior balance = total_pool_value - effective_junior_balance.
    pub fn senior_balance(&self) -> Option<u64> {
        self.total_pool_value()?
            .checked_sub(self.effective_junior_balance())
    }

    /// Collateral still physically recoverable from the WRAPPER insurance fund:
    /// `total_flushed − realized_junior_loss − total_recovered_from_wrapper`.
    ///
    /// This is the single source of truth for the `RecoverFlushedInsurance` cap AND
    /// for the H-1 resolve gates. Measuring against `total_recovered_from_wrapper`
    /// (not `total_returned`) is what makes it correct, because that counter is
    /// monotonic, bumped ONLY after the tag-57 CPI succeeds, and bounded by
    /// `total_flushed` — so this expression strictly decreases to 0 and the gate is
    /// always reachable. Two live defects on the deployed v3 program came from
    /// getting this wrong, and the two competing fixes (#262 / #270) each fixed one
    /// while keeping the other:
    ///
    /// - Capping at `flushed − returned + realized_junior_loss` (#262) NEVER reaches
    ///   zero: each recovery bumps `total_returned`, the `saturating_sub` floors at 0,
    ///   and `realized_junior_loss` is added back — so the cap parks at
    ///   `realized_junior_loss` forever. `RecoverFlushedInsurance` is permissionless
    ///   post-burn, so that is an UNBOUNDED drain of the wrapper insurance fund.
    /// - Capping at `flushed − returned` (#270, and the deployed code) can never lift
    ///   `total_recovered_from_wrapper` to `total_flushed` once the #161 phantom
    ///   settlement has moved `total_returned`, so the H-1 gate rejects FOREVER and the
    ///   market can never be resolved.
    ///
    /// Subtracting `realized_junior_loss` is what lets the gate be satisfied without
    /// windfalling senior. That capital was forfeited by the exiting junior, so pulling
    /// it back would raise `total_pool_value()` above senior's principal (senior 700 ->
    /// 1000 in the F=300/L=300 case). It stays in the wrapper insurance fund, and the
    /// gates below are lowered by the same term so resolution is still reachable.
    pub fn wrapper_recoverable(&self) -> u64 {
        self.total_flushed
            .saturating_sub(self.realized_junior_loss())
            .saturating_sub(self.total_recovered_from_wrapper)
    }

    /// The H-1 resolve threshold: all wrapper-recoverable insurance has been pulled
    /// back. Equivalent to `wrapper_recoverable() == 0`, named for the call sites.
    pub fn wrapper_fully_recovered(&self) -> bool {
        self.wrapper_recoverable() == 0
    }

    /// Book `fee_delta` atoms into pool value as earned fees, split between the
    /// junior and senior tranches exactly as `AccrueFees` does (PERC-303).
    ///
    /// Moved here from `processor::accrue_fees_inner` unchanged, so that the
    /// F-9 terminal recovery (`book_terminal_recovery`) and fee accrual share one
    /// booking path. The caller decides WHETHER to book; this only books. It writes
    /// nothing when `fee_delta == 0`.
    pub fn book_fee_delta(&mut self, fee_delta: u64) -> Result<(), crate::error::StakeError> {
        use crate::error::StakeError;
        if fee_delta == 0 {
            return Ok(());
        }
        // Snapshot pre-fee tranche balances BEFORE incrementing total_fees_earned.
        // senior_balance() derives from total_pool_value() which includes
        // total_fees_earned, so reading it post-increment would inflate the senior
        // weight in distribute_fees and systematically shortchange the junior tranche.
        // R-1: route by REAL holders. A junior sub-pool holding only its dead floor takes
        // no share (it used to whenever junior_total_lp() > 0, which since NEW-1 is
        // forever once a junior existed); a senior sub-pool holding only its dead floor
        // takes none either, so the whole fee goes to the junior tranche.
        let distribute_to_junior = self.tranche_enabled() && self.real_junior_lp() > 0;
        let junior_takes_all = distribute_to_junior && self.real_senior_lp() == 0;
        let (snapshot_junior_bal, snapshot_senior_bal) = if distribute_to_junior {
            (
                self.junior_balance(),
                self.senior_balance().ok_or(StakeError::Overflow)?,
            )
        } else {
            (0, 0)
        };

        self.total_fees_earned = self
            .total_fees_earned
            .checked_add(fee_delta)
            .ok_or(StakeError::Overflow)?;

        // PERC-303: distribute the fee delta between junior/senior sub-pools using the
        // junior fee multiplier. Senior implicitly receives the remainder since
        // senior_balance = total_pool_value() - junior_balance and total_fees_earned
        // was already incremented by the full fee_delta above.
        if distribute_to_junior {
            let junior_fee = if junior_takes_all {
                fee_delta
            } else {
                crate::math::distribute_fees(
                    snapshot_junior_bal,
                    snapshot_senior_bal,
                    self.junior_fee_mult_bps(),
                    fee_delta,
                )
                .0
            };
            self.set_junior_balance(
                self.junior_balance()
                    .checked_add(junior_fee)
                    .ok_or(StakeError::Overflow)?,
            );
            // M-2: guard — reject accrual if it would push junior_balance above pool value.
            let pv = self.total_pool_value().ok_or(StakeError::Overflow)?;
            if self.junior_balance() > pv {
                return Err(StakeError::Overflow);
            }
        }
        Ok(())
    }

    /// F-9: book the vault surplus of a pool whose wrapper market is TERMINAL
    /// (Resolved, or closed to a tombstone), after the wrapper's terminal
    /// `WithdrawInsurance` (tag 41) has paid the market's insurance budget into
    /// `pool.vault`.
    ///
    /// `surplus = vault_balance - total_pool_value()` is split by
    /// [`crate::math::terminal_recovery_split`]:
    ///
    /// - `to_returned = min(surplus, wrapper_recoverable())` is booked exactly as
    ///   `RecoverFlushedInsurance` (tag 23) books a recovery: `total_returned` and
    ///   `total_recovered_from_wrapper` both advance. This is stakers' own flushed
    ///   principal coming back, so the loss/tranche accounting that tag 23 feeds
    ///   is reused unchanged.
    /// - `to_fees` is the rest: insurance budget that stakers never flushed
    ///   (a creator top-up, liquidation fees, pushes from other sources). It is
    ///   booked as fees through [`StakePool::book_fee_delta`], and only when real
    ///   LP holders exist (F3). With only the N7 dead shares it stays in the vault
    ///   unbooked, exactly as `AccrueFees` would leave it.
    ///
    /// WHY THE WHOLE SURPLUS, NOT THE CPI DELTA. Wrapper tag 41 is permissionless
    /// (W4-PAYOUT): anyone can pay a bound market's terminal budget into
    /// `pool.vault` directly, without this program. If only this program's own CPI
    /// delta were booked, a front-runner could push the budget in first and leave
    /// it unbooked forever. Booking the surplus makes the result independent of who
    /// moved the tokens. It is safe only because the market is terminal: deposits
    /// into a resolved market are refused (`process_deposit` / `process_deposit_junior`),
    /// so a donation can no longer be used to reprice shares against a new depositor.
    /// The caller must have proved the market terminal before calling this.
    ///
    /// Returns `(to_returned, to_fees)`. Afterwards
    /// `total_pool_value() == old_value + to_returned + to_fees <= vault_balance`.
    pub fn book_terminal_recovery(
        &mut self,
        vault_balance: u64,
    ) -> Result<(u64, u64), crate::error::StakeError> {
        use crate::error::StakeError;
        let pool_value = self.total_pool_value().ok_or(StakeError::Overflow)?;
        let surplus = vault_balance.saturating_sub(pool_value);
        let (to_returned, to_fees) = crate::math::terminal_recovery_split(
            surplus,
            self.wrapper_recoverable(),
            self.has_real_lp_holders(),
        );
        if to_returned > 0 {
            self.total_returned = self
                .total_returned
                .checked_add(to_returned)
                .ok_or(StakeError::Overflow)?;
            self.total_recovered_from_wrapper = self
                .total_recovered_from_wrapper
                .checked_add(to_returned)
                .ok_or(StakeError::Overflow)?;
        }
        self.book_fee_delta(to_fees)?;
        Ok((to_returned, to_fees))
    }

    /// CLOSE-OUT RULE booking (2026-10-14), run by RecoverTerminalInsurance (29) and
    /// AdminCloseSlab (30) AFTER the creator's seed return has left the vault: book `vault_balance`
    /// for the stakers when real stakers exist ([`StakePool::book_terminal_recovery`]: principal
    /// first, the rest as fees, pro rata by LP share). On a v5 pool with NO real staker nothing
    /// is booked (it would be owned by the dead shares only, i.e. stranded for ever): the
    /// remainder stays in `pool.vault`. On v5 pools the unbooked remainder `vault_balance -
    /// total_pool_value()` is then recorded as [`StakePool::terminal_unclaimed_atoms`]. Legacy
    /// pools book exactly as before and record nothing. Returns `(to_returned, to_fees)`.
    pub fn book_closeout_remainder(
        &mut self,
        vault_balance: u64,
    ) -> Result<(u64, u64), crate::error::StakeError> {
        use crate::error::StakeError;
        if !self.is_v5_risk_mode() {
            return self.book_terminal_recovery(vault_balance);
        }
        let booked = if self.has_real_lp_holders() {
            self.book_terminal_recovery(vault_balance)?
        } else {
            (0, 0)
        };
        let unclaimed =
            vault_balance.saturating_sub(self.total_pool_value().ok_or(StakeError::Overflow)?);
        self.set_terminal_unclaimed_atoms(unclaimed);
        Ok(booked)
    }

    /// CLOSE-OUT RULE booking WITHOUT a forward (GH#311, and AdminCloseSlab): book a terminal
    /// `vault_balance` for the stakers exactly as RecoverTerminalInsurance (29) would, but leave
    /// the creator's close-out share in the vault, unbooked, for the next tag 29 to forward:
    ///
    /// ```text
    /// surplus  = vault_balance - total_pool_value()                 (saturating)
    /// reserved = closeout_creator_share(surplus, creator_class_released)
    /// book_closeout_remainder(vault_balance - reserved)
    /// ```
    ///
    /// With the same `creator_class_released` this books to the stakers exactly what tag 29 books
    /// after forwarding (tag 29 forwards `reserved` and then books `vault_balance - reserved`),
    /// and a later tag 29 then forwards exactly `reserved` and books nothing more (Kani
    /// `kani_gh311_book_before_withdraw_equals_tag29`). Passing `None` on a unitised FIRST_LOSS
    /// market reserves the seed cap alone, which is >= the true share (AdminCloseSlab has no units
    /// account); the excess is booked by the next tag 29. The caller must have proved the market
    /// terminal. Returns `(reserved, to_returned, to_fees)`.
    pub fn book_terminal_surplus_excluding_creator_share(
        &mut self,
        vault_balance: u64,
        creator_class_released: Option<u64>,
    ) -> Result<(u64, u64, u64), crate::error::StakeError> {
        use crate::error::StakeError;
        let surplus =
            vault_balance.saturating_sub(self.total_pool_value().ok_or(StakeError::Overflow)?);
        let reserved = self.closeout_creator_share(surplus, creator_class_released);
        // reserved <= surplus <= vault_balance (closeout_creator_share caps at surplus).
        let bookable = vault_balance
            .checked_sub(reserved)
            .ok_or(StakeError::Overflow)?;
        let (to_returned, to_fees) = self.book_closeout_remainder(bookable)?;
        Ok((reserved, to_returned, to_fees))
    }

    /// Tranche pools: the largest amount by which a permissionless
    /// `RecoverFlushedInsurance` (tag 23) could raise [`StakePool::senior_balance`]
    /// from the current state. Zero means `senior_balance()` is invariant under every
    /// legal recovery, so a deposit priced at today's `senior_balance()` cannot be
    /// sniping one.
    ///
    /// # Derivation
    ///
    /// A recovery raises `total_returned` (`R`), and `senior_balance()` as a function
    /// of `R` is piecewise linear with three regions:
    ///
    /// - `R < F - jb` — the loss has spilled past junior; senior absorbs, slope 1.
    /// - `F - jb <= R <= F` — junior absorbs; `effective_junior_balance()` rises by
    ///   exactly what `total_pool_value()` does, slope 0. This is why the gate must
    ///   not simply be `wrapper_recoverable() > 0`: that form fires here, where no
    ///   recovery can move `senior_balance()` at all.
    /// - `R > F` — `net_loss` has saturated, `effective_junior_balance()` is pinned at
    ///   raw `junior_balance()`, and the whole recovery lands on senior, slope 1.
    ///
    /// `wrapper_recoverable()` is the cap tag 23 enforces on itself, so evaluating at
    /// that bound gives the maximum. Both contributing terms are non-decreasing in the
    /// recovered amount. The `above` term is the cumulative admin `ReturnInsurance`
    /// not yet matched by a wrapper recovery, since `total_returned` has exactly three
    /// increment sites:
    /// `total_returned == total_recovered_from_wrapper + admin_returned + realized_junior_loss`.
    ///
    /// With `jb == 0` this collapses to `wrapper_recoverable()`, which is the
    /// non-tranche gate — the two are one formula at different junior balances.
    pub fn senior_recovery_exposure(&self) -> u64 {
        let rec = self.wrapper_recoverable();
        if rec == 0 {
            // rec == 0 forces net_loss == 0 as well (it implies total_returned >=
            // total_flushed), so both terms below would be 0 anyway. Short-circuit.
            return 0;
        }
        let net_loss = self.total_flushed.saturating_sub(self.total_returned);
        // Below the band: the portion of the loss that already spilled past junior
        // (`distribute_loss`'s senior_loss), capped by what is actually recoverable.
        let below = rec.min(net_loss.saturating_sub(self.junior_balance()));
        // Above the band: recoverable stock in excess of the accounting shortfall.
        let above = rec.saturating_sub(net_loss);
        // below + above <= net_loss + (rec - net_loss) = rec, so this cannot overflow.
        below.saturating_add(above)
    }

    /// Current struct version. Increment when layout changes.
    /// v2 (size 352 -> 384): added `pending_admin` for two-step admin rotation.
    /// v3 (size 384 -> 392): added `total_recovered_from_wrapper` (H-1 re-review
    /// fix) — the resolve-gate counter that tracks ONLY wrapper-CPI-recovered
    /// flushed insurance, distinct from `total_returned`.
    /// v4 (size 392 -> 408): promoted the #242 cooldown-timelock values to the
    /// dedicated `pending_cooldown_slots` / `cooldown_proposed_at_slot` fields,
    /// removing their aliasing of the PERC-313 HWM bytes in `_reserved[10..26]`.
    ///
    /// This MUST be 4, not a second flavour of 3: v3 is live on devnet at 392
    /// bytes, and `validate_pool_version` compares for exact equality, so reusing
    /// 3 for a 408-byte layout would let a v3 account pass the version check and
    /// then fail the length check in `pool_from_data`. Fresh-start cutover: live
    /// v3 pools are re-seeded, so no on-chain migration path is provided.
    ///
    /// v5 (size 408 -> 480): Phase 4 item 6 first-loss insurance (risk mode, consent,
    /// deployment target / buffer / hysteresis, sync clock, target timelock, S1
    /// creator forward). Fresh-start cutover (v2.2 re-seed): no v4 pool migrates.
    pub const CURRENT_VERSION: u8 = 5;

    /// v5: this pool deploys into the market's insurance (first loss).
    pub fn is_first_loss(&self) -> bool {
        self.risk_mode == RISK_MODE_FIRST_LOSS
    }

    fn v5_u64(&self, r: core::ops::Range<usize>) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self._v5_reserved[r]);
        u64::from_le_bytes(b)
    }

    fn set_v5_u64(&mut self, r: core::ops::Range<usize>, v: u64) {
        self._v5_reserved[r].copy_from_slice(&v.to_le_bytes());
    }

    /// S1: cumulative terminal surplus forwarded to the creator (bytes 464..472).
    pub fn creator_surplus_forwarded_atoms(&self) -> u64 {
        self.v5_u64(V5_RESERVED_CREATOR_SURPLUS_FORWARDED)
    }

    pub fn set_creator_surplus_forwarded_atoms(&mut self, v: u64) {
        self.set_v5_u64(V5_RESERVED_CREATOR_SURPLUS_FORWARDED, v);
    }

    /// S2: pre-stake fee backlog still owed to the creator (bytes 472..480).
    pub fn s2_backlog_owed_atoms(&self) -> u64 {
        self.v5_u64(V5_RESERVED_S2_BACKLOG_OWED)
    }

    pub fn set_s2_backlog_owed_atoms(&mut self, v: u64) {
        self.set_v5_u64(V5_RESERVED_S2_BACKLOG_OWED, v);
    }

    /// v5 risk modes (FIRST_LOSS or FEE_ONLY): the pools the close-out rule applies to. A legacy
    /// pool (risk mode 0) cannot be created by this program.
    pub fn is_v5_risk_mode(&self) -> bool {
        self.risk_mode == RISK_MODE_FIRST_LOSS || self.risk_mode == RISK_MODE_FEE_ONLY
    }

    /// Close-out seed record (bytes 457..464, u56 LE), or 0 when no close-out-rule bind recorded
    /// one (see [`V5_RESERVED_CREATOR_SEED`]).
    pub fn creator_seed_atoms(&self) -> u64 {
        if !self.creator_seed_recorded() {
            return 0;
        }
        let mut b = [0u8; 8];
        b[..7].copy_from_slice(&self._v5_reserved[V5_RESERVED_CREATOR_SEED]);
        u64::from_le_bytes(b)
    }

    /// True iff a close-out-rule bind recorded the seed (byte 333 bit 0).
    pub fn creator_seed_recorded(&self) -> bool {
        self._reserved[RESERVED_IDX_CLOSEOUT_FLAGS] & CLOSEOUT_FLAG_SEED_RECORDED != 0
    }

    /// Records the seed (saturating at [`CREATOR_SEED_MAX`]) and sets the recorded flag.
    pub fn record_creator_seed(&mut self, v: u64) {
        let b = v.min(CREATOR_SEED_MAX).to_le_bytes();
        self._v5_reserved[V5_RESERVED_CREATOR_SEED].copy_from_slice(&b[..7]);
        self._reserved[RESERVED_IDX_CLOSEOUT_FLAGS] |= CLOSEOUT_FLAG_SEED_RECORDED;
    }

    /// M-2 (security review 2026-10-14): forget the seed record (bytes 457..464 zeroed, flag
    /// cleared). Called when the insurance authority or operator is rotated back to the creator
    /// (tags 20 / 22): from then on the creator controls the fund again and only a fresh bind
    /// (tag 19) may record a seed. A stale record would let the creator take staker growth up to
    /// a seed it already withdrew.
    pub fn clear_creator_seed(&mut self) {
        self._v5_reserved[V5_RESERVED_CREATOR_SEED].copy_from_slice(&[0u8; 7]);
        self._reserved[RESERVED_IDX_CLOSEOUT_FLAGS] &= !CLOSEOUT_FLAG_SEED_RECORDED;
    }

    /// Every atom this pool has sent to the creator (`pool.admin`) out of the vault: the S1
    /// creator-class cursor of earlier builds (448) plus the terminal surplus counter (464), the
    /// only counter this build advances. Saturating (both are bounded by the vault's history).
    pub fn creator_total_forwarded_atoms(&self) -> u64 {
        self.creator_forwarded_atoms
            .saturating_add(self.creator_surplus_forwarded_atoms())
    }

    /// The seed not yet returned: `seed - forwarded` (saturating). An upper bound of what the
    /// creator can still receive (the unitised FIRST_LOSS cap may be lower).
    pub fn creator_seed_remaining(&self) -> u64 {
        self.creator_seed_atoms()
            .saturating_sub(self.creator_total_forwarded_atoms())
    }

    /// CLOSE-OUT RULE: the creator's share of a terminal `surplus` (vault above the booked pool
    /// value): `math::closeout_creator_share(surplus, seed, forwarded, creator_class_released)`
    /// for v5 pools, 0 for legacy pools. `creator_class_released` = the wrapper's
    /// `creator_paid_to_stake_atoms` on a unitised FIRST_LOSS market, `None` otherwise.
    pub fn closeout_creator_share(&self, surplus: u64, creator_class_released: Option<u64>) -> u64 {
        if !self.is_v5_risk_mode() {
            return 0;
        }
        crate::math::closeout_creator_share(
            surplus,
            self.creator_seed_atoms(),
            self.creator_total_forwarded_atoms(),
            creator_class_released,
        )
    }

    /// D8: the wrapper market's `resolved_slot` as first observed by this program (bytes 4..8 of
    /// the pool, the former `_padding`; LE u32; 0 = not observed). The wrapper's CloseSlab
    /// tombstone erases the market's `resolved_slot`, so the maturity gate (`MATURITY_GATE_SLOTS`)
    /// needs this copy. The wrapper reads none of bytes 4..8 (it reads offset 0 and 8+), the pool
    /// size is unchanged. A slot above `u32::MAX` (decades away) is not recorded: the gate is off
    /// rather than wrong.
    pub fn terminal_slot_record(&self) -> Option<u64> {
        let v = u32::from_le_bytes(self._padding);
        (v != 0).then_some(v as u64)
    }

    /// D8: record the terminal slot once (never overwritten: a market resolves once).
    pub fn record_terminal_slot(&mut self, slot: u64) {
        if self.terminal_slot_record().is_none() {
            if let Ok(v) = u32::try_from(slot) {
                self._padding = v.to_le_bytes();
            }
        }
    }

    /// Recorded unclaimed terminal surplus (bytes 281..288 + 334). See
    /// [`MODE_PADDING_TERMINAL_UNCLAIMED`].
    pub fn terminal_unclaimed_atoms(&self) -> u64 {
        let mut b = [0u8; 8];
        b[..7].copy_from_slice(&self._mode_padding[MODE_PADDING_TERMINAL_UNCLAIMED]);
        b[7] = self._reserved[RESERVED_IDX_UNCLAIMED_HI];
        u64::from_le_bytes(b)
    }

    pub fn set_terminal_unclaimed_atoms(&mut self, v: u64) {
        let b = v.to_le_bytes();
        self._mode_padding[MODE_PADDING_TERMINAL_UNCLAIMED].copy_from_slice(&b[..7]);
        self._reserved[RESERVED_IDX_UNCLAIMED_HI] = b[7];
    }

    /// Set discriminator in first 8 bytes of _reserved and version in byte 8.
    /// Call on init.
    pub fn set_discriminator(&mut self) {
        self._reserved[..8].copy_from_slice(&STAKE_POOL_DISCRIMINATOR);
        self._reserved[8] = Self::CURRENT_VERSION;
    }

    /// Read the struct version (byte 8 of _reserved). Returns 0 for pre-versioning accounts.
    pub fn version(&self) -> u8 {
        self._reserved[8]
    }

    /// Validate discriminator. Only accepts the correct discriminator bytes.
    ///
    /// FINDING-10: The zeroed-data branch was removed. Accepting all-zero discriminators
    /// allows uninitialized or zeroed accounts to pass validation, enabling an attacker to
    /// pass a freshly-allocated account as a valid pool. All real StakePool accounts must
    /// have been initialized via set_discriminator() and will have the correct
    /// STAKE_POOL_DISCRIMINATOR bytes set.
    pub fn validate_discriminator(&self) -> bool {
        let disc = &self._reserved[..8];
        disc == STAKE_POOL_DISCRIMINATOR
    }

    // ════════════════════════════════════════════════════════════
    // PERC-313: High-Water Mark Protection — _reserved layout
    // ════════════════════════════════════════════════════════════
    // Bytes 0-7:   discriminator (STAKE_POOL_DISCRIMINATOR)
    // Byte  8:     version
    // Byte  9:     market_resolved  ← PERC-303 (DO NOT use for HWM)
    // Byte  10:    hwm_enabled (0 = off, 1 = on)
    // Bytes 11-12: hwm_floor_bps (u16 LE, default 5000 = 50%)
    // Bytes 13-15: reserved padding
    // Bytes 16-23: epoch_high_water_tvl (u64 LE)
    // Bytes 24-31: hwm_last_epoch (u64 LE)
    // Bytes 32-63: used by PERC-303 tranche state + asset_admin_burned
    //              (see layout above)
    //
    // CRITICAL: hwm_enabled was previously at byte 9 — the same byte used by
    // market_resolved (PERC-303).  That collision meant enabling HWM caused the
    // pool to appear resolved (blocking deposits), and resolving the market
    // caused HWM to appear enabled (applying withdrawal floor post-resolution).
    // Moved to byte 10 which PERC-303 explicitly reserved for PERC-313 HWM use.

    /// Whether high-water mark protection is enabled.
    /// Stored at _reserved[10] — byte 9 is owned by market_resolved (PERC-303).
    pub fn hwm_enabled(&self) -> bool {
        self._reserved[10] == 1
    }

    /// Set high-water mark enabled flag.
    pub fn set_hwm_enabled(&mut self, enabled: bool) {
        self._reserved[10] = if enabled { 1 } else { 0 };
    }

    /// High-water mark floor in basis points (e.g. 5000 = 50%).
    pub fn hwm_floor_bps(&self) -> u16 {
        u16::from_le_bytes([self._reserved[11], self._reserved[12]])
    }

    /// Set high-water mark floor bps.
    pub fn set_hwm_floor_bps(&mut self, bps: u16) {
        let bytes = bps.to_le_bytes();
        self._reserved[11] = bytes[0];
        self._reserved[12] = bytes[1];
    }

    /// Epoch high-water mark TVL (max pool value seen in current epoch).
    /// Safe read from _reserved[16..24] — panics only if array size changes structurally.
    pub fn epoch_high_water_tvl(&self) -> u64 {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self._reserved[16..24]);
        u64::from_le_bytes(bytes)
    }

    /// Set epoch high-water mark TVL.
    pub fn set_epoch_high_water_tvl(&mut self, tvl: u64) {
        self._reserved[16..24].copy_from_slice(&tvl.to_le_bytes());
    }

    /// Last epoch when HWM was updated.
    /// Safe read from _reserved[24..32] — panics only if array size changes structurally.
    pub fn hwm_last_epoch(&self) -> u64 {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self._reserved[24..32]);
        u64::from_le_bytes(bytes)
    }

    /// Set last HWM epoch.
    pub fn set_hwm_last_epoch(&mut self, epoch: u64) {
        self._reserved[24..32].copy_from_slice(&epoch.to_le_bytes());
    }

    /// Refresh HWM tracking for a new epoch. If current epoch differs from
    /// the stored epoch, reset epoch_high_water_tvl to the current pool value.
    /// Then update the HWM if current_tvl exceeds it.
    /// Returns the (possibly updated) epoch_high_water_tvl.
    pub fn refresh_hwm(&mut self, current_epoch: u64, current_tvl: u64) -> u64 {
        if current_epoch != self.hwm_last_epoch() {
            // New epoch — reset HWM to current TVL
            self.set_epoch_high_water_tvl(current_tvl);
            self.set_hwm_last_epoch(current_epoch);
        } else if current_tvl > self.epoch_high_water_tvl() {
            // Same epoch — raise the water mark
            self.set_epoch_high_water_tvl(current_tvl);
        }
        self.epoch_high_water_tvl()
    }

    /// Total pool value = deposited - withdrawn - flushed + returned.
    ///
    /// This equals the actual vault balance and reflects what LP holders can withdraw.
    /// - Flushed tokens leave the vault (moved to wrapper insurance).
    /// - Returned tokens come back to vault (withdrawn from insurance after resolution).
    ///
    /// IMPORTANT: Do NOT use `deposited - withdrawn + returned` — that double-counts
    /// because returned tokens are already in the vault, and deposited conceptually
    /// includes the flushed amount. Missing `-flushed` causes phantom inflation
    /// that makes the pool insolvent after any flush+return cycle.
    pub fn total_pool_value(&self) -> Option<u64> {
        // #169: sum in a wide SIGNED intermediate. In mode 1 a withdrawer's payout
        // includes their share of accrued fees, so `total_withdrawn` can legitimately
        // exceed `total_deposited` once fees have been paid out. The old left-to-right
        // `total_deposited.checked_sub(total_withdrawn)` then underflowed to None and
        // PERMANENTLY BRICKED the pool (LP funds trapped) even though the true value was
        // still positive. Computing in i128 makes evaluation order irrelevant; we only
        // fail closed when the FINAL value is genuinely out of range — i.e. negative
        // (insolvent: claims exceed assets) or impossibly large. This preserves the
        // insolvency guard while eliminating the false-underflow brick.
        //
        // PERC-272: accrued trading fees count toward a mode-1 trading pool's value.
        // PERC-272: accrued trading fees count toward a trading pool's value.
        // 2026-07-19: mode-0 insurance pools also accrue fees (the insurance
        // leg of the trade-fee split), so their fees count too. Both modes now
        // include total_fees_earned; the field is 0 for any pool that has never
        // accrued, so this is a no-op for existing mode-0 pools.
        let fees = self.total_fees_earned as i128;
        // #161: subtract realized (forfeited) junior loss — dead value the exit booking
        // added to `total_returned` but that is NOT claimable by senior. Normally 0.
        let value = self.total_deposited as i128
            - self.total_withdrawn as i128
            - self.total_flushed as i128
            + self.total_returned as i128
            + fees
            - self.realized_junior_loss() as i128;
        if value < 0 || value > u64::MAX as i128 {
            None
        } else {
            Some(value as u64)
        }
    }

    /// Principal-basis TVL: `deposited − withdrawn − flushed + returned`, WITHOUT
    /// accrued trading fees. This is the basis the deposit cap is enforced against
    /// (issue #154): the cap limits contributed principal/exposure, not fee
    /// appreciation. Using `total_pool_value()` (fee-inclusive) for the cap meant a
    /// mode-1 trading pool that earned fees would silently lock out new deposits even
    /// though contributed principal was below the cap. LP pricing still uses
    /// `total_pool_value()` (fee-inclusive). For mode-0 pools this equals
    /// `total_pool_value()`.
    pub fn principal_tvl(&self) -> Option<u64> {
        // #169: same i128 widening as total_pool_value(). In mode 1, fee-inclusive
        // withdrawals can push total_withdrawn past total_deposited; the old checked_sub
        // underflowed to None and bricked DEPOSITS (the cap check fails closed on None).
        // A principal basis can't be negative, so clamp a net-negative result to 0 — no
        // live principal means the cap simply admits new deposits, rather than bricking.
        // #161: realized (forfeited) junior loss is dead value, excluded from the cap basis.
        let value = self.total_deposited as i128
            - self.total_withdrawn as i128
            - self.total_flushed as i128
            + self.total_returned as i128
            - self.realized_junior_loss() as i128;
        Some(value.clamp(0, u64::MAX as i128) as u64)
    }

    /// Calculate LP tokens for a deposit amount.
    /// Delegates to pure math module (Kani-verified).
    /// Returns None if pool accounting is broken (total_pool_value() underflows).
    pub fn calc_lp_for_deposit(&self, amount: u64) -> Option<u64> {
        let pv = self.total_pool_value()?;
        crate::math::calc_lp_for_deposit(self.total_lp_supply, pv, amount)
    }

    /// Calculate collateral for burning LP tokens.
    /// Delegates to pure math module (Kani-verified).
    /// NOTE: Actual withdrawal limited by vault balance (buffer).
    pub fn calc_collateral_for_withdraw(&self, lp_amount: u64) -> Option<u64> {
        let pv = self.total_pool_value()?;
        crate::math::calc_collateral_for_withdraw(self.total_lp_supply, pv, lp_amount)
    }
}

/// Derive the stake pool PDA for a given slab.
/// This PDA also becomes the wrapper admin after TransferAdmin.
// ════════════════════════════════════════════════════════════════════════════
// #290 — WRAPPER FEE-PAYOUT COUNTER (read-only cross-program layout contract)
//
// Mode-0 fee revenue arrives as a bare SPL transfer from the wrapper's
// permissionless tag 87 (`WithdrawInsuranceReserveToStake`) into `pool.vault`,
// indistinguishable on the token account from a raw donation. The wrapper does,
// however, keep a monotonic ledger of exactly those transfers:
// `WrapperConfigV16::insurance_reserve_withdrawn_atoms`, advanced by the
// TRANSFERRED amount at the same site that issues the transfer, and whose only
// legal destination is this pool's vault (`load_bound_stake_pool`). Reading it
// lets `AccrueFees` book wrapper-paid fees and nothing else.
//
// Offsets (identical in the deployed wrapper a9318945 (v18), the v18.1
// candidate 3262608b, and the CI-pinned v17 wrapper 15eb8b0c):
//   [0..8)   MAGIC            = 0x5045_5243_5631_3600 ("PERCV16\0")
//   [8..10)  VERSION          (17 or 18: not checked, the config layout below
//                              is the same in both)
//   [10]     kind             = KIND_MARKET (1)
//   [16..592) WrapperConfigV16 (WRAPPER_CONFIG_LEN = 576); its four u128 fee
//            counters sit at config 496..560 in the order lp_accrued,
//            lp_withdrawn, insurance_reserve_accrued, insurance_reserve_withdrawn
//   => insurance_reserve_withdrawn_atoms = account bytes [560..576), u128 LE.
//
// `tests/mode0_fee_attribution_e2e.rs` pins this against a REAL wrapper .so by
// checking the neighbouring fee-share defaults (1600/4800/1600) at [576..582).
// If the wrapper ever moves this field, that test fails; update the constant
// here and redeploy together.
// ════════════════════════════════════════════════════════════════════════════
pub const WRAPPER_MAGIC: u64 = 0x5045_5243_5631_3600;
pub const WRAPPER_KIND_MARKET: u8 = 1;
pub const WRAPPER_OFF_KIND: usize = 10;
pub const WRAPPER_OFF_INSURANCE_RESERVE_WITHDRAWN: usize = 16 + 544;
/// `insurance_reserve_accrued_atoms`, the u128 directly before the withdrawn counter.
pub const WRAPPER_OFF_INSURANCE_RESERVE_ACCRUED: usize = 16 + 528;

/// Read `insurance_reserve_withdrawn_atoms` from a wrapper market account's raw
/// bytes. Returns `None` if the account is too short, is not initialized with the
/// wrapper magic, or is not a market (e.g. a closed-market tombstone).
pub fn read_wrapper_insurance_reserve_withdrawn(data: &[u8]) -> Option<u128> {
    let end = WRAPPER_OFF_INSURANCE_RESERVE_WITHDRAWN.checked_add(16)?;
    if data.len() < end {
        return None;
    }
    let magic = u64::from_le_bytes(data[0..8].try_into().ok()?);
    if magic != WRAPPER_MAGIC || data[WRAPPER_OFF_KIND] != WRAPPER_KIND_MARKET {
        return None;
    }
    Some(u128::from_le_bytes(
        data[WRAPPER_OFF_INSURANCE_RESERVE_WITHDRAWN..end]
            .try_into()
            .ok()?,
    ))
}

// ════════════════════════════════════════════════════════════════════════════
// F-9: WRAPPER MARKET TERMINAL STATE (raw read, same coupling model as #290 above)
//
// Terminal insurance recovery (stake tag 29) and the resolved-market deposit gate
// need to know whether the bound wrapper market is TERMINAL. Two raw shapes are:
//
//   * Resolved: kind == KIND_MARKET (1) and the engine header `mode` byte == 1.
//     `mode` sits at MARKET_GROUP_OFF (592 = HEADER_LEN 16 + WRAPPER_CONFIG_LEN
//     576) + offset_of!(MarketGroupV16HeaderAccount, mode) (658 since the 083a0d08 port;
//     674 on rc23, 626 at layout 18) = 1250. Derived in `wrapper_layout.rs`. Values: 0 Live, 1 Resolved, 2 Recovery (`decode_market_mode`).
//     Recovery (2) is NOT terminal and is treated as not-resolved here.
//   * Closed: kind == KIND_CLOSED_MARKET (8), the tombstone CloseSlab leaves
//     (`state::write_closed_market_tombstone`). Our fork's value is 8, not the
//     upstream 5.
//
// `tests/f9_terminal_insurance_recovery_e2e.rs` pins the mode offset against the
// REAL wrapper .so: byte 1250 (1266 on rc23, 1218 on v2.1) is 0
// while Live and 1 after ResolveMarket. If the engine header moves, that test fails;
// update the constant here and redeploy together.
// ════════════════════════════════════════════════════════════════════════════
pub const WRAPPER_KIND_CLOSED_MARKET: u8 = 8;
pub const WRAPPER_HEADER_LEN: usize = 16;
pub const WRAPPER_OFF_VERSION: usize = 8;
/// The only wrapper account VERSION whose engine header this program has pinned
/// (`constants::VERSION` = 19 in wrapper f576bffc / feat/v22-wave-b; 18 in the v2.1
/// wrappers deploy/v18.2-wrapper@6377376a and P1 c0ffaefa, which stake v2.2 refuses).
pub const WRAPPER_SUPPORTED_VERSION: u16 = crate::wrapper_layout::WRAPPER_VERSION;
/// `MIN_MARKET_ACCOUNT_LEN = MARKET_GROUP_OFF (592) + MARKET_GROUP_LEN (790)` on
/// the pinned layout. A market account shorter than this cannot hold the engine
/// header, so the mode byte at [`WRAPPER_OFF_MODE`] is not trusted.
pub const WRAPPER_MIN_MARKET_LEN: usize = crate::wrapper_layout::MIN_MARKET_ACCOUNT_LEN;
pub const WRAPPER_OFF_MODE: usize = crate::wrapper_layout::MARKET_MODE_OFF;
pub const WRAPPER_MODE_LIVE: u8 = 0;
pub const WRAPPER_MODE_RESOLVED: u8 = 1;
pub const WRAPPER_MODE_RECOVERY: u8 = 2;

/// Terminal state of a wrapper market account, read from raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapperTerminal {
    /// A pinned-layout market in Live or Recovery mode.
    NotTerminal,
    /// A pinned-layout market whose engine mode is Resolved.
    Resolved,
    /// A pinned-layout CloseSlab tombstone (exactly `WRAPPER_HEADER_LEN` bytes).
    Closed,
    /// Anything this program has NOT pinned: wrong magic, a VERSION other than
    /// [`WRAPPER_SUPPORTED_VERSION`], an unknown kind, a market shorter than
    /// [`WRAPPER_MIN_MARKET_LEN`], a tombstone of the wrong length, or a mode byte
    /// outside {0, 1, 2}. Callers REFUSE (`UnsupportedWrapperLayout`, 32): on an
    /// unpinned layout, byte 1266 is not known to be the mode, so it proves nothing.
    UnknownLayout,
}

/// F-9: classify a wrapper market account. The caller must already have checked
/// the account's key (== `pool.slab`) and owner (== `pool.percolator_program`).
/// Fails closed: only the exact pinned layout (magic, VERSION 19, kind, length)
/// is ever classified; everything else is `UnknownLayout`.
pub fn read_wrapper_terminal(data: &[u8]) -> WrapperTerminal {
    if data.len() < WRAPPER_HEADER_LEN {
        return WrapperTerminal::UnknownLayout;
    }
    let magic = u64::from_le_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ]);
    let version = u16::from_le_bytes([data[WRAPPER_OFF_VERSION], data[WRAPPER_OFF_VERSION + 1]]);
    if magic != WRAPPER_MAGIC || version != WRAPPER_SUPPORTED_VERSION {
        return WrapperTerminal::UnknownLayout;
    }
    match data[WRAPPER_OFF_KIND] {
        WRAPPER_KIND_CLOSED_MARKET if data.len() == WRAPPER_HEADER_LEN => WrapperTerminal::Closed,
        WRAPPER_KIND_MARKET if crate::wrapper_layout::market_len_tiles(data.len()) => {
            match data[WRAPPER_OFF_MODE] {
                WRAPPER_MODE_RESOLVED => WrapperTerminal::Resolved,
                WRAPPER_MODE_LIVE | WRAPPER_MODE_RECOVERY => WrapperTerminal::NotTerminal,
                _ => WrapperTerminal::UnknownLayout,
            }
        }
        _ => WrapperTerminal::UnknownLayout,
    }
}

/// D8: the `resolved_slot` of a pinned-layout wrapper MARKET account whose engine mode is
/// Resolved. `None` for anything else (live, tombstone, unpinned layout) or a zero slot; the
/// caller then has no terminal slot and the maturity gate is off. The caller must already have
/// checked the account's key (== `pool.slab`) and owner (== `pool.percolator_program`).
pub fn read_wrapper_resolved_slot(data: &[u8]) -> Option<u64> {
    if read_wrapper_terminal(data) != WrapperTerminal::Resolved {
        return None;
    }
    let off = crate::wrapper_layout::MARKET_RESOLVED_SLOT_OFF;
    let v = u64::from_le_bytes(data.get(off..off + 8)?.try_into().ok()?);
    (v != 0).then_some(v)
}

/// FEE_ONLY growth-plan reading: the engine `insurance` balance of a pinned-layout wrapper
/// MARKET account (magic, VERSION 19, kind 1, length >= the engine header). `None` for anything
/// else (closed tombstone, unpinned layout, short account): the caller refuses. The caller must
/// already have checked the key (== `pool.slab`) and owner (== `pool.percolator_program`).
pub fn read_wrapper_engine_insurance(data: &[u8]) -> Option<u128> {
    if !crate::wrapper_layout::header_is_pinned(data)
        || data.get(WRAPPER_OFF_KIND) != Some(&WRAPPER_KIND_MARKET)
        || data.len() < WRAPPER_MIN_MARKET_LEN
    {
        return None;
    }
    let off = crate::wrapper_layout::MARKET_INSURANCE_OFF;
    Some(u128::from_le_bytes(data.get(off..off + 16)?.try_into().ok()?))
}

/// M-1 / M-1b: the engine readings the close-out seed is measured from at bind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WrapperBindInsurance {
    /// Engine header `insurance` (925), `vault` (909), `source_insurance_credit_reserved_total_atoms` (1069).
    pub insurance: u128,
    pub vault: u128,
    pub credit_reserved: u128,
    /// Engine `config.max_market_slots` (626).
    pub max_market_slots: u32,
    /// ASSET 0's own remaining budget: `(budget_long - spent_long) + (budget_short - spent_short)`
    /// from its engine slot (3065 / 3081 / 3097 / 3113), i.e. the wrapper's
    /// `market_insurance_remaining_view(group, 0)` before its `min(insurance)`.
    pub asset0_budget_remaining: u128,
    /// Asset 0's stale K/F cohorts (2775 / 2783): non-zero = a hidden loss reservation exists.
    pub asset0_stale_long: u64,
    pub asset0_stale_short: u64,
}

/// M-1 / M-1b: read [`WrapperBindInsurance`] from a pinned-layout wrapper MARKET account long
/// enough to hold asset 0's engine slot fields. `None` for anything else, or a corrupt
/// `spent > budget` (the engine's own `domain_budget_remaining_parts` fails there too); the
/// caller refuses.
pub fn read_wrapper_bind_insurance(data: &[u8]) -> Option<WrapperBindInsurance> {
    use crate::wrapper_layout as wl;
    if !wl::header_is_pinned(data)
        || data.get(WRAPPER_OFF_KIND) != Some(&WRAPPER_KIND_MARKET)
        || data.len() < WRAPPER_MIN_MARKET_LEN
    {
        return None;
    }
    let r128 = |off: usize| -> Option<u128> {
        Some(u128::from_le_bytes(data.get(off..off + 16)?.try_into().ok()?))
    };
    let r64 = |off: usize| -> Option<u64> {
        Some(u64::from_le_bytes(data.get(off..off + 8)?.try_into().ok()?))
    };
    let long = r128(wl::ASSET0_INS_BUDGET_LONG_OFF)?.checked_sub(r128(wl::ASSET0_INS_SPENT_LONG_OFF)?)?;
    let short =
        r128(wl::ASSET0_INS_BUDGET_SHORT_OFF)?.checked_sub(r128(wl::ASSET0_INS_SPENT_SHORT_OFF)?)?;
    Some(WrapperBindInsurance {
        insurance: r128(wl::MARKET_INSURANCE_OFF)?,
        vault: r128(wl::MARKET_VAULT_OFF)?,
        credit_reserved: r128(wl::MARKET_INS_CREDIT_RESERVED_OFF)?,
        max_market_slots: u32::from_le_bytes(
            data.get(wl::MARKET_MAX_MARKET_SLOTS_OFF..wl::MARKET_MAX_MARKET_SLOTS_OFF + 4)?
                .try_into()
                .ok()?,
        ),
        asset0_budget_remaining: long.checked_add(short)?,
        asset0_stale_long: r64(wl::ASSET0_STALE_COUNT_LONG_OFF)?,
        asset0_stale_short: r64(wl::ASSET0_STALE_COUNT_SHORT_OFF)?,
    })
}

/// GH#331: the staker fee leg a wrapper tag 87 (`WithdrawInsuranceReserveToStake`) would pay into
/// the pool vault right now. The claim `insurance_reserve_accrued - insurance_reserve_withdrawn`
/// is clamped exactly as tag 87 clamps it:
///
/// ```text
/// min(claim, insurance - credit_reserved - budget_total - rent_unrouted, vault)   (saturating)
/// ```
///
/// `Some(0)` where tag 87 pays nothing: the market is not Live, asset 0's insurance authority is not
/// `vault_auth` (the pool is not bound), or the market is not single-asset (the rent term reads
/// asset 0 only; v5 pools are single-asset). `None` for anything but a pinned-layout wrapper
/// MARKET account, or a corrupt `withdrawn > accrued`; the caller refuses. Tag 87's temporary
/// refusals (a lagged band mark, a matured Live market) are not modelled: they delay the payout,
/// they do not reduce it (a resolved market is paid once terminal-empty).
pub fn read_wrapper_staker_fee_leg(data: &[u8], vault_auth: &[u8; 32]) -> Option<u128> {
    use crate::wrapper_layout as wl;
    let b = read_wrapper_bind_insurance(data)?;
    if data.get(WRAPPER_OFF_MODE) != Some(&0)
        || b.max_market_slots != 1
        || read_wrapper_asset0_insurance_keys(data)?.0 != *vault_auth
    {
        return Some(0);
    }
    let r128 = |off: usize| -> Option<u128> {
        Some(u128::from_le_bytes(
            data.get(off..off + 16)?.try_into().ok()?,
        ))
    };
    let claim = r128(WRAPPER_OFF_INSURANCE_RESERVE_ACCRUED)?
        .checked_sub(r128(WRAPPER_OFF_INSURANCE_RESERVE_WITHDRAWN)?)?;
    let available = b
        .insurance
        .saturating_sub(b.credit_reserved)
        .saturating_sub(r128(wl::MARKET_INS_BUDGET_TOTAL_OFF)?)
        .saturating_sub(r128(wl::ASSET0_RENT_UNROUTED_OFF)?);
    Some(claim.min(available).min(b.vault))
}

/// M-4 (AUD-S2-3): the two wrapper fields that decide whether anyone other than `marketauth` can
/// ever make the market multi-asset: engine `config.max_market_slots` (626) and the wrapper's
/// `permissionless_market_init_fee` (128). `None` for anything but a pinned-layout wrapper MARKET
/// account long enough to hold the engine header; the caller refuses.
pub fn read_wrapper_asset_append_guard(data: &[u8]) -> Option<(u32, u128)> {
    use crate::wrapper_layout as wl;
    if !wl::header_is_pinned(data)
        || data.get(WRAPPER_OFF_KIND) != Some(&WRAPPER_KIND_MARKET)
        || data.len() < wl::MIN_MARKET_ACCOUNT_LEN
    {
        return None;
    }
    let slots = u32::from_le_bytes(
        data.get(wl::MARKET_MAX_MARKET_SLOTS_OFF..wl::MARKET_MAX_MARKET_SLOTS_OFF + 4)?
            .try_into()
            .ok()?,
    );
    let fee = u128::from_le_bytes(
        data.get(wl::MARKET_PERMISSIONLESS_INIT_FEE_OFF..wl::MARKET_PERMISSIONLESS_INIT_FEE_OFF + 16)?
            .try_into()
            .ok()?,
    );
    Some((slots, fee))
}

/// M-2: asset 0's `(insurance_authority, insurance_operator)` of a pinned-layout wrapper MARKET
/// account (profile at the start of asset slot 0). `None` for anything else; the caller refuses.
pub fn read_wrapper_asset0_insurance_keys(data: &[u8]) -> Option<([u8; 32], [u8; 32])> {
    if !crate::wrapper_layout::header_is_pinned(data)
        || data.get(WRAPPER_OFF_KIND) != Some(&WRAPPER_KIND_MARKET)
    {
        return None;
    }
    let a = crate::wrapper_layout::ASSET0_INSURANCE_AUTHORITY_OFF;
    let o = crate::wrapper_layout::ASSET0_INSURANCE_OPERATOR_OFF;
    Some((
        data.get(a..a + 32)?.try_into().ok()?,
        data.get(o..o + 32)?.try_into().ok()?,
    ))
}

/// authfreeze-d5d3ee7: whether asset 0's insurance authority/operator are FROZEN (wrapper p4_flags bit 4)
/// on a pinned-layout wrapper MARKET account. `None` for anything else: the caller then skips its
/// pre-check and the wrapper (which enforces the freeze itself) decides.
pub fn read_wrapper_insurance_auth_frozen(data: &[u8]) -> Option<bool> {
    if !crate::wrapper_layout::header_is_pinned(data)
        || data.get(WRAPPER_OFF_KIND) != Some(&WRAPPER_KIND_MARKET)
    {
        return None;
    }
    let flags = *data.get(crate::wrapper_layout::ASSET0_P4_FLAGS_OFF)?;
    Some(flags & crate::wrapper_layout::P4_FLAG_INSURANCE_AUTH_FROZEN != 0)
}

pub fn derive_pool_pda(program_id: &Pubkey, slab: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[b"stake_pool", slab.as_ref()], program_id)
}

/// Derive the vault authority PDA for a given pool.
/// Controls: LP mint authority + vault token account authority.
pub fn derive_vault_authority(program_id: &Pubkey, pool: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[b"vault_auth", pool.as_ref()], program_id)
}

/// Derive the per-user deposit PDA.
pub fn derive_deposit_pda(program_id: &Pubkey, pool: &Pubkey, user: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(
        &[b"stake_deposit", pool.as_ref(), user.as_ref()],
        program_id,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrapper_market_bytes(counter: u128) -> Vec<u8> {
        let mut d = vec![0u8; 592];
        d[0..8].copy_from_slice(&WRAPPER_MAGIC.to_le_bytes());
        d[8..10].copy_from_slice(&WRAPPER_SUPPORTED_VERSION.to_le_bytes());
        d[WRAPPER_OFF_KIND] = WRAPPER_KIND_MARKET;
        d[WRAPPER_OFF_INSURANCE_RESERVE_WITHDRAWN..WRAPPER_OFF_INSURANCE_RESERVE_WITHDRAWN + 16]
            .copy_from_slice(&counter.to_le_bytes());
        d
    }

    // ── F-9: wrapper terminal-state reader + terminal booking ──

    fn wrapper_market_with_mode(mode: u8) -> Vec<u8> {
        let mut d = vec![0u8; 4107]; // cap-1 market: 592 + 790 + 2725
        d[0..8].copy_from_slice(&WRAPPER_MAGIC.to_le_bytes());
        d[8..10].copy_from_slice(&WRAPPER_SUPPORTED_VERSION.to_le_bytes());
        d[WRAPPER_OFF_KIND] = WRAPPER_KIND_MARKET;
        d[WRAPPER_OFF_MODE] = mode;
        d
    }

    fn tombstone() -> Vec<u8> {
        let mut t = vec![0u8; WRAPPER_HEADER_LEN];
        t[0..8].copy_from_slice(&WRAPPER_MAGIC.to_le_bytes());
        t[8..10].copy_from_slice(&WRAPPER_SUPPORTED_VERSION.to_le_bytes());
        t[WRAPPER_OFF_KIND] = WRAPPER_KIND_CLOSED_MARKET;
        t
    }

    #[test]
    fn test_f9_read_wrapper_terminal() {
        use WrapperTerminal::*;
        assert_eq!(WRAPPER_OFF_MODE, 1250); // v2.1: 1218, v2.2 rc23: 1266
        assert_eq!(WRAPPER_MIN_MARKET_LEN, 1382);
        assert_eq!(
            read_wrapper_terminal(&wrapper_market_with_mode(0)),
            NotTerminal
        );
        assert_eq!(
            read_wrapper_terminal(&wrapper_market_with_mode(1)),
            Resolved
        );
        assert_eq!(
            read_wrapper_terminal(&wrapper_market_with_mode(2)),
            NotTerminal
        );
        assert_eq!(read_wrapper_terminal(&tombstone()), Closed);
        // Exactly the minimum market length is accepted.
        let min = wrapper_market_with_mode(1)[..WRAPPER_MIN_MARKET_LEN].to_vec();
        assert_eq!(read_wrapper_terminal(&min), Resolved);
    }

    /// Security INFO: every unpinned shape fails CLOSED (UnknownLayout), never
    /// NotTerminal (which would let a deposit through) and never Resolved.
    #[test]
    fn test_f9_read_wrapper_terminal_fails_closed_on_unpinned_layout() {
        use WrapperTerminal::*;
        // Wrong magic (market and tombstone).
        let mut m = wrapper_market_with_mode(1);
        m[0] ^= 0xff;
        assert_eq!(read_wrapper_terminal(&m), UnknownLayout);
        let mut t = tombstone();
        t[0] ^= 0xff;
        assert_eq!(read_wrapper_terminal(&t), UnknownLayout);
        // Any other VERSION: 17 (v17 layout, mode elsewhere), 18 (v2.1: the mode byte is
        // 48 B EARLIER, so trusting 1266 there would be a silent misread), 20 (future), 0.
        for v in [0u16, 17, 18, 20, u16::MAX] {
            let mut m = wrapper_market_with_mode(1);
            m[8..10].copy_from_slice(&v.to_le_bytes());
            assert_eq!(
                read_wrapper_terminal(&m),
                UnknownLayout,
                "market version {v}"
            );
            let mut m0 = wrapper_market_with_mode(0);
            m0[8..10].copy_from_slice(&v.to_le_bytes());
            assert_eq!(
                read_wrapper_terminal(&m0),
                UnknownLayout,
                "live market version {v}"
            );
            let mut t = tombstone();
            t[8..10].copy_from_slice(&v.to_le_bytes());
            assert_eq!(
                read_wrapper_terminal(&t),
                UnknownLayout,
                "tombstone version {v}"
            );
        }
        // Market too short to hold the engine header (mode byte present or not).
        let short = wrapper_market_with_mode(1)[..WRAPPER_MIN_MARKET_LEN - 1].to_vec();
        assert_eq!(read_wrapper_terminal(&short), UnknownLayout);
        let shorter = wrapper_market_with_mode(1)[..WRAPPER_OFF_MODE].to_vec();
        assert_eq!(read_wrapper_terminal(&shorter), UnknownLayout);
        // Tombstone of the wrong length.
        let mut long_t = tombstone();
        long_t.push(0);
        assert_eq!(read_wrapper_terminal(&long_t), UnknownLayout);
        // Unknown mode value.
        assert_eq!(
            read_wrapper_terminal(&wrapper_market_with_mode(3)),
            UnknownLayout
        );
        assert_eq!(
            read_wrapper_terminal(&wrapper_market_with_mode(0xff)),
            UnknownLayout
        );
        // Unknown kind.
        let mut k = wrapper_market_with_mode(1);
        k[WRAPPER_OFF_KIND] = 5; // upstream's KIND_CLOSED_MARKET, not ours
        assert_eq!(read_wrapper_terminal(&k), UnknownLayout);
        // Empty / sub-header.
        assert_eq!(read_wrapper_terminal(&[]), UnknownLayout);
        assert_eq!(read_wrapper_terminal(&[0u8; 15]), UnknownLayout);
    }

    /// R-1 helper semantics, every pool history.
    #[test]
    fn r1_real_lp_helpers() {
        let m = MINIMUM_LIQUIDITY;
        let mut p = StakePool::zeroed();
        // Empty fresh pool.
        assert_eq!(
            (p.dead_lp(), p.real_lp_supply(), p.has_real_lp_holders()),
            (None, 0, false)
        );

        // Non-tranche genesis 5_000 (lock recorded before the supply increment).
        p.record_floor_lock(false);
        p.total_lp_supply = 5_000;
        assert_eq!(p.dead_lp(), Some((m, 0)));
        assert_eq!(p.real_lp_supply(), 5_000 - m);
        p.total_lp_supply = m; // everyone out
        assert!(!p.has_real_lp_holders());

        // Tranches on later; first junior locks its own floor.
        p.set_tranche_enabled(true);
        p.record_floor_lock(true);
        p.total_lp_supply = m + 3_000;
        p.set_junior_total_lp(3_000);
        assert_eq!(p.dead_lp(), Some((m, m)));
        assert_eq!(
            (p.real_senior_lp(), p.real_junior_lp(), p.real_lp_supply()),
            (0, 2_000, 2_000)
        );
        p.total_lp_supply = 2 * m;
        p.set_junior_total_lp(m);
        assert!(!p.has_real_lp_holders(), "two floors, no real holder");

        // Legacy pool (flags 0, one pre-fix floor): pre-fix F3 rule and routing.
        let mut l = StakePool::zeroed();
        l.set_tranche_enabled(true);
        l.total_lp_supply = 1_500;
        l.set_junior_total_lp(500);
        assert_eq!(l.dead_lp(), None);
        assert_eq!(
            (l.real_lp_supply(), l.real_junior_lp(), l.real_senior_lp()),
            (500, 500, 1_000)
        );
        // Legacy senior-genesis pool whose junior emptied: the next junior lock also
        // records the legacy floor on the senior side, after which it is exact.
        l.set_junior_total_lp(0);
        l.total_lp_supply = 1_000;
        l.record_floor_lock(true);
        assert_eq!(l.dead_lp(), Some((m, m)));
        // Legacy junior-genesis pool whose senior is empty: senior lock records junior's.
        let mut k = StakePool::zeroed();
        k.set_tranche_enabled(true);
        k.total_lp_supply = 4_000;
        k.set_junior_total_lp(4_000);
        k.record_floor_lock(false);
        assert_eq!(k.dead_lp(), Some((m, m)));
    }

    fn f9_pool(deposited: u64, flushed: u64, lp: u64) -> StakePool {
        let mut p = StakePool::zeroed();
        p.is_initialized = 1;
        p.set_discriminator();
        p.total_deposited = deposited;
        p.total_flushed = flushed;
        p.total_lp_supply = lp;
        p
    }

    #[test]
    fn test_f9_book_terminal_recovery_principal_then_fees() {
        // 10M deposited, 4M flushed: pool value 6M. Wrapper returns 5M.
        let mut p = f9_pool(10_000_000, 4_000_000, 10_001_000);
        assert_eq!(p.total_pool_value(), Some(6_000_000));
        let (r, f) = p.book_terminal_recovery(11_000_000).unwrap();
        assert_eq!((r, f), (4_000_000, 1_000_000));
        assert_eq!(
            p.total_pool_value(),
            Some(11_000_000),
            "value == vault balance"
        );
        assert_eq!(p.total_recovered_from_wrapper, 4_000_000);
        assert_eq!(p.total_returned, 4_000_000);
        assert_eq!(p.total_fees_earned, 1_000_000);
        assert!(p.wrapper_fully_recovered());
        // Idempotent: a second booking at the same balance books nothing.
        assert_eq!(p.book_terminal_recovery(11_000_000).unwrap(), (0, 0));
    }

    #[test]
    fn test_f9_book_terminal_recovery_dead_shares_leave_fees_unbooked() {
        let mut p = f9_pool(1_000, 0, MINIMUM_LIQUIDITY);
        let (r, f) = p.book_terminal_recovery(1_000 + 5_000_000).unwrap();
        assert_eq!((r, f), (0, 0), "F3: nothing booked to the dead shares");
        assert_eq!(p.total_fees_earned, 0);
    }

    // ── GH#311 (close-out line): Withdraw books exactly what tag 29 books ──

    /// FIRST_LOSS pool of the e2e scene: 12M deposited, 6M deployed, seed `seed` recorded.
    fn gh311_fl_pool(seed: u64) -> StakePool {
        let mut p = f9_pool(12_000_000, 6_000_000, 12_000_000);
        p.risk_mode = RISK_MODE_FIRST_LOSS;
        p.record_creator_seed(seed);
        p
    }

    /// Tag 29 after a direct tag 41 (amount 0): forward the share, book the rest. Returns the
    /// atoms forwarded and leaves `vault` at its post-forward balance.
    fn gh311_tag29(p: &mut StakePool, vault: &mut u64, released: Option<u64>) -> u64 {
        let surplus = *vault - p.total_pool_value().unwrap();
        let c = p.closeout_creator_share(surplus, released);
        *vault -= c;
        p.set_creator_surplus_forwarded_atoms(p.creator_surplus_forwarded_atoms() + c);
        p.book_closeout_remainder(*vault).unwrap();
        c
    }

    /// For each (seed, creator class released): booking before a Withdraw leaves the stakers'
    /// booked value EXACTLY where tag 29 leaves it, reserves exactly tag 29's creator share, and
    /// a later tag 29 forwards that share and books nothing more.
    #[test]
    fn gh311_withdraw_booking_equals_tag29_booking_first_loss() {
        // (seed at bind, creator class released, case)
        for (seed, released) in [
            (5_000_000u64, 5_000_000u64), // plain: the models agree
            (3_000_000, 5_000_000),       // growth above the seed: 2M to the stakers
            (5_000_000, 4_230_770),       // creator class lost value: creator gets what is left
            (5_000_000, 0),               // partial tag 41 inside the stake class
        ] {
            let fund = 6_000_000 + released;
            let balance = 6_000_000 + fund; // liquid + the direct tag-41 payment
            let mut a = gh311_fl_pool(seed);
            let mut va = balance;
            let ca = gh311_tag29(&mut a, &mut va, Some(released));
            assert_eq!(ca, seed.min(released), "tag 29 forwards min(seed, released)");

            let mut b = gh311_fl_pool(seed);
            let (reserved, r, f) = b
                .book_terminal_surplus_excluding_creator_share(balance, Some(released))
                .unwrap();
            assert_eq!(reserved, ca, "seed {seed} released {released}: reserved == tag 29 share");
            assert_eq!(
                b.total_pool_value(),
                a.total_pool_value(),
                "seed {seed} released {released}: stakers priced at tag 29's books"
            );
            assert_eq!((b.total_returned, b.total_fees_earned), (a.total_returned, a.total_fees_earned));
            assert_eq!(r + f, fund - reserved);
            assert_eq!(balance - b.total_pool_value().unwrap(), reserved, "only the share unbooked");
            // A later tag 29 forwards exactly the reserved share and books nothing twice.
            let mut vb = balance;
            let before = (b.total_returned, b.total_fees_earned);
            let cb = gh311_tag29(&mut b, &mut vb, Some(released));
            assert_eq!(cb, reserved);
            assert_eq!((b.total_returned, b.total_fees_earned), before, "no double booking");
            assert_eq!(vb, va);
            assert_eq!(b.total_pool_value(), a.total_pool_value());
        }
    }

    /// Idempotent: a second booking at the same balance books nothing and reserves the same.
    #[test]
    fn gh311_withdraw_booking_is_idempotent() {
        let mut p = gh311_fl_pool(3_000_000);
        let first = p
            .book_terminal_surplus_excluding_creator_share(17_000_000, Some(5_000_000))
            .unwrap();
        assert_eq!(first, (3_000_000, 6_000_000, 2_000_000));
        let second = p
            .book_terminal_surplus_excluding_creator_share(17_000_000, Some(5_000_000))
            .unwrap();
        assert_eq!(second, (3_000_000, 0, 0));
    }

    /// FEE_ONLY (`None`, the seed alone): growth above the seed is booked, the seed is not.
    #[test]
    fn gh311_withdraw_booking_fee_only_books_growth_only() {
        let mut p = f9_pool(12_000_000, 0, 12_000_000);
        p.risk_mode = RISK_MODE_FEE_ONLY;
        p.record_creator_seed(3_000_000);
        let (reserved, r, f) = p
            .book_terminal_surplus_excluding_creator_share(12_000_000 + 5_000_000, None)
            .unwrap();
        assert_eq!((reserved, r, f), (3_000_000, 0, 2_000_000));
        assert_eq!(p.total_pool_value(), Some(14_000_000));
        // Fund below the seed: everything is the creator's, nothing is booked.
        let mut q = f9_pool(12_000_000, 0, 12_000_000);
        q.risk_mode = RISK_MODE_FEE_ONLY;
        q.record_creator_seed(5_000_000);
        let got = q
            .book_terminal_surplus_excluding_creator_share(12_000_000 + 4_000_000, None)
            .unwrap();
        assert_eq!(got, (4_000_000, 0, 0));
        assert_eq!(q.total_pool_value(), Some(12_000_000));
    }

    /// AdminCloseSlab's `None` on a unitised FIRST_LOSS market reserves the seed cap, which is
    /// >= the true share; never less (the creator can never be shorted by the close).
    #[test]
    fn gh311_close_slab_none_reserves_at_least_the_true_share() {
        for released in [0u64, 4_230_770, 5_000_000, 7_000_000] {
            let mut exact = gh311_fl_pool(5_000_000);
            let mut capped = gh311_fl_pool(5_000_000);
            let bal = 6_000_000 + 6_000_000 + released;
            let (re, _, _) = exact
                .book_terminal_surplus_excluding_creator_share(bal, Some(released))
                .unwrap();
            let (rc, _, _) = capped.book_terminal_surplus_excluding_creator_share(bal, None).unwrap();
            assert!(rc >= re, "released {released}: seed-cap reservation {rc} >= share {re}");
            assert!(capped.total_pool_value() <= exact.total_pool_value());
        }
    }

    /// Legacy (non-v5) pool: no creator share; the whole surplus is booked, as tag 29 does.
    #[test]
    fn gh311_withdraw_booking_legacy_books_everything() {
        let mut p = f9_pool(10_000_000, 4_000_000, 10_001_000);
        let got = p.book_terminal_surplus_excluding_creator_share(11_000_000, Some(9)).unwrap();
        assert_eq!(got, (0, 4_000_000, 1_000_000));
    }

    /// Dead shares only: nothing booked, the non-creator rest recorded unclaimed (as tag 29).
    #[test]
    fn gh311_withdraw_booking_no_real_staker_books_nothing() {
        let mut p = f9_pool(1_000, 0, MINIMUM_LIQUIDITY);
        p.risk_mode = RISK_MODE_FEE_ONLY;
        p.record_creator_seed(3_000_000);
        let got = p
            .book_terminal_surplus_excluding_creator_share(1_000 + 5_000_000, None)
            .unwrap();
        assert_eq!(got, (3_000_000, 0, 0));
        assert_eq!(p.total_pool_value(), Some(1_000));
        assert_eq!(p.terminal_unclaimed_atoms(), 2_000_000);
    }

    /// Balance at or below the booked value: nothing reserved, nothing booked.
    #[test]
    fn gh311_withdraw_booking_no_surplus_is_a_no_op() {
        let mut p = gh311_fl_pool(5_000_000);
        let v0 = p.total_pool_value();
        assert_eq!(
            p.book_terminal_surplus_excluding_creator_share(5_000_000, Some(5_000_000))
                .unwrap(),
            (0, 0, 0)
        );
        assert_eq!(p.total_pool_value(), v0);
    }

    #[test]
    fn test_f9_book_terminal_recovery_balance_below_value_books_nothing() {
        let mut p = f9_pool(10_000_000, 0, 10_001_000);
        assert_eq!(p.book_terminal_recovery(9_000_000).unwrap(), (0, 0));
        assert_eq!(p.total_pool_value(), Some(10_000_000));
    }

    #[test]
    fn test_f9_book_fee_delta_tranche_split_matches_accrue() {
        // Tranche pool: the fee split must go through distribute_fees exactly as
        // AccrueFees does (book_fee_delta is the moved AccrueFees body).
        let mut p = f9_pool(10_000_000, 0, 10_001_000);
        p.set_tranche_enabled(true);
        p.set_junior_balance(2_000_000);
        p.set_junior_total_lp(2_000_000);
        p.set_junior_fee_mult_bps(20_000);
        let jb0 = p.junior_balance();
        let sb0 = p.senior_balance().unwrap();
        let (jf, _) = crate::math::distribute_fees(jb0, sb0, 20_000, 1_000_000);
        p.book_fee_delta(1_000_000).unwrap();
        assert_eq!(p.junior_balance(), jb0 + jf);
        assert_eq!(p.total_fees_earned, 1_000_000);
        assert!(jf > 0 && jf < 1_000_000);
    }

    #[test]
    fn test_290_read_wrapper_counter() {
        assert_eq!(WRAPPER_OFF_INSURANCE_RESERVE_WITHDRAWN, 560);
        assert_eq!(
            read_wrapper_insurance_reserve_withdrawn(&wrapper_market_bytes(123_456)),
            Some(123_456)
        );
        // Too short.
        assert_eq!(read_wrapper_insurance_reserve_withdrawn(&[0u8; 575]), None);
        // Wrong magic.
        let mut d = wrapper_market_bytes(1);
        d[0] ^= 1;
        assert_eq!(read_wrapper_insurance_reserve_withdrawn(&d), None);
        // Not a market (e.g. portfolio kind 2, or a tombstone).
        let mut d = wrapper_market_bytes(1);
        d[WRAPPER_OFF_KIND] = 2;
        assert_eq!(read_wrapper_insurance_reserve_withdrawn(&d), None);
    }

    /// The staker fee leg reader reproduces tag 87's clamp, and reads 0 wherever tag 87 pays nothing.
    #[test]
    fn staker_fee_leg_is_the_tag87_payout() {
        use crate::wrapper_layout as wl;
        let va = [7u8; 32];
        let put = |d: &mut Vec<u8>, off: usize, v: u128| {
            d[off..off + 16].copy_from_slice(&v.to_le_bytes())
        };
        let mut d = wrapper_market_with_mode(0);
        d[wl::MARKET_MAX_MARKET_SLOTS_OFF..wl::MARKET_MAX_MARKET_SLOTS_OFF + 4]
            .copy_from_slice(&1u32.to_le_bytes());
        d[wl::ASSET0_INSURANCE_AUTHORITY_OFF..wl::ASSET0_INSURANCE_AUTHORITY_OFF + 32]
            .copy_from_slice(&va);
        put(&mut d, WRAPPER_OFF_INSURANCE_RESERVE_ACCRUED, 1_000);
        put(&mut d, WRAPPER_OFF_INSURANCE_RESERVE_WITHDRAWN, 400); // claim 600
        put(&mut d, wl::MARKET_INSURANCE_OFF, 10_000);
        put(&mut d, wl::MARKET_INS_CREDIT_RESERVED_OFF, 100);
        put(&mut d, wl::MARKET_INS_BUDGET_TOTAL_OFF, 9_000);
        put(&mut d, wl::ASSET0_RENT_UNROUTED_OFF, 400); // engine surplus 500
        put(&mut d, wl::MARKET_VAULT_OFF, 1_000_000);
        assert_eq!(
            read_wrapper_staker_fee_leg(&d, &va),
            Some(500),
            "engine surplus binds"
        );
        put(&mut d, wl::ASSET0_RENT_UNROUTED_OFF, 0);
        assert_eq!(
            read_wrapper_staker_fee_leg(&d, &va),
            Some(600),
            "claim binds"
        );
        put(&mut d, wl::MARKET_VAULT_OFF, 550);
        assert_eq!(
            read_wrapper_staker_fee_leg(&d, &va),
            Some(550),
            "engine vault binds"
        );
        // Tag 87 pays nothing: not Live, not bound to this pool, multi-asset.
        d[WRAPPER_OFF_MODE] = 2;
        assert_eq!(read_wrapper_staker_fee_leg(&d, &va), Some(0));
        d[WRAPPER_OFF_MODE] = 0;
        assert_eq!(read_wrapper_staker_fee_leg(&d, &[8u8; 32]), Some(0));
        d[wl::MARKET_MAX_MARKET_SLOTS_OFF] = 2;
        assert_eq!(read_wrapper_staker_fee_leg(&d, &va), Some(0));
        d[wl::MARKET_MAX_MARKET_SLOTS_OFF] = 1;
        // Corrupt counters and an unpinned header fail closed.
        put(&mut d, WRAPPER_OFF_INSURANCE_RESERVE_WITHDRAWN, 1_001);
        assert_eq!(read_wrapper_staker_fee_leg(&d, &va), None);
        put(&mut d, WRAPPER_OFF_INSURANCE_RESERVE_WITHDRAWN, 400);
        d[8] ^= 1;
        assert_eq!(read_wrapper_staker_fee_leg(&d, &va), None);
    }

    #[test]
    fn test_290_attribution_flag_is_reserved_60_and_independent() {
        let mut p = StakePool::zeroed();
        assert!(!p.fee_attribution_armed());
        p.set_fee_attribution_armed(true);
        assert_eq!(p._reserved[60], 1);
        assert!(!p.asset_admin_burned(), "[59] untouched");
        assert_eq!(p.realized_junior_loss(), 0, "[51..59] untouched");
        p.set_asset_admin_burned(true);
        assert!(p.fee_attribution_armed());
        p.set_fee_attribution_armed(false);
        assert!(p.asset_admin_burned());
    }

    #[test]
    fn test_stake_pool_size() {
        // Ensure struct is packed correctly (no surprise padding)
        assert_eq!(STAKE_POOL_SIZE, std::mem::size_of::<StakePool>());
        // v4 size: v3's 392 + pending_cooldown_slots[8] + cooldown_proposed_at_slot[8]
        //   = 408. v5 (Phase 4 item 6) APPENDS 72 bytes of first-loss fields at 408
        //   = 480; no existing offset moves.
        assert_eq!(STAKE_POOL_SIZE, 480);
    }

    #[test]
    fn test_stake_deposit_size() {
        assert_eq!(STAKE_DEPOSIT_SIZE, std::mem::size_of::<StakeDeposit>());
        // 1+1+6 + 2*32 + 2*8 + 64 = 8 + 64 + 16 + 64 = 152
        assert_eq!(STAKE_DEPOSIT_SIZE, 152);
    }

    #[test]
    fn test_pool_value_normal() {
        let mut pool = StakePool::zeroed();
        pool.total_deposited = 1000;
        pool.total_withdrawn = 300;
        pool.total_flushed = 0;
        pool.total_returned = 0;
        assert_eq!(pool.total_pool_value(), Some(700));
    }

    #[test]
    fn test_pool_value_with_flush() {
        let mut pool = StakePool::zeroed();
        pool.total_deposited = 1000;
        pool.total_withdrawn = 0;
        pool.total_flushed = 500;
        pool.total_returned = 0;
        // Flushed reduces accessible value: 1000 - 0 - 500 + 0 = 500
        assert_eq!(pool.total_pool_value(), Some(500));
    }

    #[test]
    fn test_pool_value_with_flush_and_returns() {
        let mut pool = StakePool::zeroed();
        pool.total_deposited = 1000;
        pool.total_withdrawn = 300;
        pool.total_flushed = 500;
        pool.total_returned = 200;
        // 1000 - 300 - 500 + 200 = 400
        assert_eq!(pool.total_pool_value(), Some(400));
    }

    #[test]
    fn test_pool_value_full_return_conservation() {
        let mut pool = StakePool::zeroed();
        pool.total_deposited = 1000;
        pool.total_withdrawn = 0;
        pool.total_flushed = 500;
        pool.total_returned = 500;
        // Full return: 1000 - 0 - 500 + 500 = 1000 (back to original)
        assert_eq!(pool.total_pool_value(), Some(1000));
    }

    #[test]
    fn test_pool_value_overdrawn() {
        let mut pool = StakePool::zeroed();
        pool.total_deposited = 100;
        pool.total_withdrawn = 200;
        assert_eq!(pool.total_pool_value(), None);
    }

    #[test]
    fn test_pool_value_overflushed() {
        let mut pool = StakePool::zeroed();
        pool.total_deposited = 1000;
        pool.total_withdrawn = 0;
        pool.total_flushed = 1001;
        // Can't flush more than deposited-withdrawn → None
        assert_eq!(pool.total_pool_value(), None);
    }

    #[test]
    fn test_calc_lp_first_depositor() {
        let mut pool = StakePool::zeroed();
        pool.total_deposited = 0;
        pool.total_withdrawn = 0;
        pool.total_lp_supply = 0;
        assert_eq!(pool.calc_lp_for_deposit(1000), Some(1000));
    }

    #[test]
    fn test_calc_lp_pro_rata() {
        let mut pool = StakePool::zeroed();
        pool.total_deposited = 2000;
        pool.total_withdrawn = 0;
        pool.total_lp_supply = 1000;
        // deposit 500 → 500 * 1000 / 2000 = 250
        assert_eq!(pool.calc_lp_for_deposit(500), Some(250));
    }

    #[test]
    fn test_calc_lp_broken_accounting_returns_none() {
        // total_withdrawn > total_deposited: accounting underflow.
        // calc_lp_for_deposit must propagate None, not silently treat pv as 0.
        let mut pool = StakePool::zeroed();
        pool.total_deposited = 100;
        pool.total_withdrawn = 200;
        pool.total_lp_supply = 50;
        assert_eq!(pool.calc_lp_for_deposit(100), None);
    }

    #[test]
    fn test_calc_lp_first_depositor_still_works() {
        // Fresh pool: total_pool_value() returns Some(0), not None.
        // First deposit must still get 1:1 LP tokens.
        let pool = StakePool::zeroed();
        assert_eq!(pool.total_pool_value(), Some(0));
        assert_eq!(pool.calc_lp_for_deposit(1000), Some(1000));
    }

    #[test]
    fn test_calc_lp_fully_flushed_pool_blocks_deposit() {
        // Pool fully flushed to insurance: pv=0 but lp_supply>0.
        // New deposits must be blocked to protect existing LP claims.
        let mut pool = StakePool::zeroed();
        pool.total_deposited = 1000;
        pool.total_flushed = 1000;
        pool.total_lp_supply = 100;
        assert_eq!(pool.total_pool_value(), Some(0));
        assert_eq!(pool.calc_lp_for_deposit(100), None);
    }

    #[test]
    fn test_calc_collateral_proportional() {
        let mut pool = StakePool::zeroed();
        pool.total_deposited = 2000;
        pool.total_withdrawn = 0;
        pool.total_lp_supply = 1000;
        // N7: burn 250 LP -> 250 * (2000+1) / (1000+1) = 499.75... -> floor 499
        // (was exact 500 pre-offset; see math::VIRTUAL_SHARES/VIRTUAL_ASSETS).
        assert_eq!(pool.calc_collateral_for_withdraw(250), Some(499));
    }

    #[test]
    fn test_pda_derivation_deterministic() {
        let program_id = Pubkey::new_unique();
        let slab = Pubkey::new_unique();

        let (pda1, bump1) = derive_pool_pda(&program_id, &slab);
        let (pda2, bump2) = derive_pool_pda(&program_id, &slab);
        assert_eq!(pda1, pda2);
        assert_eq!(bump1, bump2);
    }

    #[test]
    fn test_pda_different_slabs_different_pdas() {
        let program_id = Pubkey::new_unique();
        let slab1 = Pubkey::new_unique();
        let slab2 = Pubkey::new_unique();

        let (pda1, _) = derive_pool_pda(&program_id, &slab1);
        let (pda2, _) = derive_pool_pda(&program_id, &slab2);
        assert_ne!(pda1, pda2);
    }

    #[test]
    fn test_vault_auth_derives_from_pool() {
        let program_id = Pubkey::new_unique();
        let slab = Pubkey::new_unique();

        let (pool_pda, _) = derive_pool_pda(&program_id, &slab);
        let (vault_auth, _) = derive_vault_authority(&program_id, &pool_pda);

        // vault_auth should be different from pool
        assert_ne!(vault_auth, pool_pda);

        // Should be deterministic
        let (vault_auth2, _) = derive_vault_authority(&program_id, &pool_pda);
        assert_eq!(vault_auth, vault_auth2);
    }

    #[test]
    fn test_deposit_pda_per_user() {
        let program_id = Pubkey::new_unique();
        let pool = Pubkey::new_unique();
        let user1 = Pubkey::new_unique();
        let user2 = Pubkey::new_unique();

        let (dep1, _) = derive_deposit_pda(&program_id, &pool, &user1);
        let (dep2, _) = derive_deposit_pda(&program_id, &pool, &user2);
        assert_ne!(dep1, dep2);
    }

    #[test]
    fn test_deposit_pda_per_pool() {
        let program_id = Pubkey::new_unique();
        let pool1 = Pubkey::new_unique();
        let pool2 = Pubkey::new_unique();
        let user = Pubkey::new_unique();

        let (dep1, _) = derive_deposit_pda(&program_id, &pool1, &user);
        let (dep2, _) = derive_deposit_pda(&program_id, &pool2, &user);
        assert_ne!(dep1, dep2);
    }

    #[test]
    fn test_pubkey_helpers() {
        let mut pool = StakePool::zeroed();
        let key = Pubkey::new_unique();
        pool.slab = key.to_bytes();
        assert_eq!(pool.slab_pubkey(), key);

        let admin = Pubkey::new_unique();
        pool.admin = admin.to_bytes();
        assert_eq!(pool.admin_pubkey(), admin);
    }

    // ── PERC-313: HWM Accessors ──

    #[test]
    fn test_hwm_defaults_zero() {
        let pool = StakePool::zeroed();
        assert!(!pool.hwm_enabled());
        assert_eq!(pool.hwm_floor_bps(), 0);
        assert_eq!(pool.epoch_high_water_tvl(), 0);
        assert_eq!(pool.hwm_last_epoch(), 0);
    }

    #[test]
    fn test_hwm_set_enabled() {
        let mut pool = StakePool::zeroed();
        pool.set_hwm_enabled(true);
        assert!(pool.hwm_enabled());
        pool.set_hwm_enabled(false);
        assert!(!pool.hwm_enabled());
    }

    #[test]
    fn test_hwm_set_floor_bps() {
        let mut pool = StakePool::zeroed();
        pool.set_hwm_floor_bps(5000);
        assert_eq!(pool.hwm_floor_bps(), 5000);
        pool.set_hwm_floor_bps(10_000);
        assert_eq!(pool.hwm_floor_bps(), 10_000);
    }

    #[test]
    fn test_hwm_set_epoch_tvl() {
        let mut pool = StakePool::zeroed();
        pool.set_epoch_high_water_tvl(1_000_000);
        assert_eq!(pool.epoch_high_water_tvl(), 1_000_000);
    }

    #[test]
    fn test_hwm_set_last_epoch() {
        let mut pool = StakePool::zeroed();
        pool.set_hwm_last_epoch(42);
        assert_eq!(pool.hwm_last_epoch(), 42);
    }

    #[test]
    fn test_refresh_hwm_new_epoch_resets() {
        let mut pool = StakePool::zeroed();
        pool.set_hwm_last_epoch(5);
        pool.set_epoch_high_water_tvl(2000);
        // New epoch — should reset to current TVL
        let hwm = pool.refresh_hwm(6, 1500);
        assert_eq!(hwm, 1500);
        assert_eq!(pool.hwm_last_epoch(), 6);
    }

    #[test]
    fn test_refresh_hwm_same_epoch_raises() {
        let mut pool = StakePool::zeroed();
        pool.set_hwm_last_epoch(5);
        pool.set_epoch_high_water_tvl(1000);
        // Same epoch, higher TVL — should raise
        let hwm = pool.refresh_hwm(5, 1500);
        assert_eq!(hwm, 1500);
    }

    #[test]
    fn test_refresh_hwm_same_epoch_no_lower() {
        let mut pool = StakePool::zeroed();
        pool.set_hwm_last_epoch(5);
        pool.set_epoch_high_water_tvl(2000);
        // Same epoch, lower TVL — should NOT lower the mark
        let hwm = pool.refresh_hwm(5, 1500);
        assert_eq!(hwm, 2000);
    }

    #[test]
    fn test_hwm_does_not_clobber_discriminator() {
        let mut pool = StakePool::zeroed();
        pool.set_discriminator();
        let disc_before: [u8; 8] = pool._reserved[..8].try_into().unwrap();

        pool.set_hwm_enabled(true);
        pool.set_hwm_floor_bps(5000);
        pool.set_epoch_high_water_tvl(1_000_000);
        pool.set_hwm_last_epoch(42);

        let disc_after: [u8; 8] = pool._reserved[..8].try_into().unwrap();
        assert_eq!(
            disc_before, disc_after,
            "HWM must not clobber discriminator"
        );
        assert_eq!(
            pool.version(),
            StakePool::CURRENT_VERSION,
            "HWM must not clobber version"
        );
    }

    // ── PERC-8422: PR#94 State Collision Unit Tests ──

    /// Verify hwm_enabled and market_resolved are at distinct byte offsets.
    #[test]
    fn test_hwm_and_market_resolved_independent() {
        let mut pool = StakePool::zeroed();
        pool.set_discriminator();

        // Enable HWM → market_resolved must stay false
        pool.set_hwm_enabled(true);
        assert!(pool.hwm_enabled());
        assert!(
            !pool.market_resolved(),
            "hwm_enabled clobbered market_resolved"
        );

        // Resolve market → hwm_enabled must stay true
        pool.set_market_resolved(true);
        assert!(pool.market_resolved());
        assert!(pool.hwm_enabled(), "market_resolved clobbered hwm_enabled");

        // Disable HWM → market_resolved must stay true
        pool.set_hwm_enabled(false);
        assert!(!pool.hwm_enabled());
        assert!(
            pool.market_resolved(),
            "clearing hwm_enabled cleared market_resolved"
        );

        // Unresolve market → hwm_enabled must stay false
        pool.set_market_resolved(false);
        assert!(!pool.market_resolved());
        assert!(!pool.hwm_enabled());
    }

    /// Verify byte offsets: market_resolved at [9], hwm_enabled at [10].
    #[test]
    fn test_state_layout_byte_offsets() {
        let mut pool = StakePool::zeroed();
        pool.set_discriminator();

        pool.set_market_resolved(true);
        assert_eq!(pool._reserved[9], 1, "market_resolved should be at byte 9");
        assert_eq!(pool._reserved[10], 0, "byte 10 should be untouched");

        pool.set_market_resolved(false);
        pool.set_hwm_enabled(true);
        assert_eq!(pool._reserved[9], 0, "byte 9 should be untouched");
        assert_eq!(pool._reserved[10], 1, "hwm_enabled should be at byte 10");
    }

    #[test]
    fn test_asset_admin_burned_flag_uses_reserved_byte_59() {
        let mut pool = StakePool::zeroed();
        assert!(!pool.asset_admin_burned());

        pool.set_realized_junior_loss(0x0102_0304_0506_0708);
        pool.set_asset_admin_burned(true);

        assert!(pool.asset_admin_burned());
        assert_eq!(
            pool._reserved[59], 1,
            "asset_admin_burned should be byte 59"
        );
        assert_eq!(
            pool.realized_junior_loss(),
            0x0102_0304_0506_0708,
            "asset_admin_burned must not clobber realized_junior_loss"
        );

        pool.set_asset_admin_burned(false);
        assert!(!pool.asset_admin_burned());
        assert_eq!(pool._reserved[59], 0);
        assert_eq!(pool.realized_junior_loss(), 0x0102_0304_0506_0708);
    }

    #[test]
    fn test_pool_value_returns_overflow() {
        let mut pool = StakePool::zeroed();
        pool.total_deposited = u64::MAX;
        pool.total_withdrawn = 0;
        pool.total_flushed = 0;
        pool.total_returned = 1;
        // u64::MAX - 0 - 0 + 1 overflows → None
        assert_eq!(pool.total_pool_value(), None);
    }
}
