//! The ONE place stake pins the wrapper market-account layout.
//!
//! Stake never links the wrapper crate (its solana 1.18 graph does not resolve against
//! this crate's solana 2.2 graph), so every field it needs off a wrapper market slab is
//! read RAW at a fixed offset. Before v2.2 those offsets were hand-computed absolute
//! numbers repeated in `cpi.rs`, `state.rs` and five test files, and a layout change
//! (v2.2: engine `V16Config` +40 B) moved all of them at once. Two of the readers
//! failed loudly (`AssetGenerationMismatch`, Custom(65), wrapper tag-65); the terminal
//! reader in `state.rs` would not have: it kept classifying the slab from a byte that
//! was no longer the engine `mode`.
//!
//! The structure here is deliberate. There are only THREE moving inputs:
//!
//!   * [`MARKET_GROUP_LEN`]: `size_of::<MarketGroupV16HeaderAccount>()`; the engine
//!     header that sits at [`MARKET_GROUP_OFF`] and places asset slot 0 after it;
//!   * [`GROUP_NEXT_MARKET_ID_OFF`] and [`GROUP_MODE_OFF`]: header-relative offsets of
//!     the two engine-header fields stake reads. They sit AFTER `V16ConfigAccount`, so
//!     they move whenever the config grows;
//!   * the wrapper's own per-asset profile offsets (`ASSET_*`), which live inside the
//!     fixed 1024-byte `ASSET_ORACLE_WRAPPER_LEN` slot and do not move with the engine.
//!
//! Every absolute offset below is DERIVED from those, then pinned by value in the
//! `const _` asserts at the bottom, so editing one input without the others is a
//! compile error rather than a silent misread. `tests/f9_wrapper_layout_pin.rs` and
//! `tests/wrapper_layout_v22_pin.rs` re-derive them against the real wrapper `.so` /
//! source.
//!
//! GROUND TRUTH (v2.2 Wave B): wrapper `dcccrypto/percolator-prog` `f576bffc`
//! (`feat/v22-wave-b`, PR #533), `VERSION = 19`, engine `dcccrypto/percolator`
//! `30b2ec20` (`feat/v22-band-rent`, PR #279), `V16_LAYOUT_DISCRIMINATOR = 19`.
//! Obtained with `core::mem::offset_of!` against the real wrapper/engine types
//! (a throwaway probe test, not committed). Layout 18 (v2.1) values are kept as
//! `V21_*` so the pin tests can prove the move.

/// Wrapper account header: magic u64, version u16, kind u8, pad (16 bytes).
pub const HEADER_LEN: usize = 16;
/// `WrapperConfigV16` (unchanged in v2.2).
pub const WRAPPER_CONFIG_LEN: usize = 576;

/// The wrapper account VERSION stake has pinned. Bumped 18 -> 19 with the engine
/// layout flag day (`V16_LAYOUT_DISCRIMINATOR` 18 -> 19). The wrapper stamps it in
/// every account header; stake refuses anything else (`UnsupportedWrapperLayout`).
pub const WRAPPER_VERSION: u16 = 19;

/// Start of the engine `MarketGroupV16HeaderAccount` inside a market account.
pub const MARKET_GROUP_OFF: usize = HEADER_LEN + WRAPPER_CONFIG_LEN;
/// `size_of::<MarketGroupV16HeaderAccount>()`. v2.1: 758. v2.2 rc23: 806
/// (`V16ConfigAccount` +40 B: band_bps, band_max_epoch_slots, band_max_pin_slots,
/// rent_max_e9_per_slot, band_max_positions_per_side [Wave B review, engine 30b2ec20]).
/// Now 790: Toly's upstream 083a0d08 (ported) drops the 16-byte `public_b_chunk_atoms` config
/// field (`V16ConfigAccount` 297 -> 281 B), so every header field after the config moves -16.
pub const MARKET_GROUP_LEN: usize = 790;
/// The v2.2 header before upstream 083a0d08 dropped `public_b_chunk_atoms` (16 B).
pub const V22_RC23_MARKET_GROUP_LEN: usize = 806;
pub const V21_MARKET_GROUP_LEN: usize = 758;

/// Header-relative offset of `next_market_id` (the asset-generation frontier,
/// `ResolveMarket` tag 19). v2.1: 581; v2.2 rc23: 629; now 613 (config -16 B).
pub const GROUP_NEXT_MARKET_ID_OFF: usize = 613;
/// Header-relative offset of the engine `mode` byte (0 Live, 1 Resolved, 2 Recovery).
/// v2.1: 626; v2.2 rc23: 674; now 658.
pub const GROUP_MODE_OFF: usize = 658;
/// Header-relative offset of the engine `insurance` balance (u128 LE; the fund wrapper tag 41
/// withdraws at terminal). 333 = market_group_id 32 + `V16ConfigAccount` 281 +
/// asset_slot_capacity 4 + vault 16. CLOSE-OUT RULE (2026-10-14, every v5 mode): read once, at
/// BindInsuranceAuthority, to record the creator's seed. Was 349 by `offset_of!` against engine
/// 3ce4cbd1 (rc23: header 806, mode 674, next_market_id 629). Since the 083a0d08 port every header
/// offset here is -16, re-measured with `offset_of!` on engine 58466a0d: header 790, mode 658,
/// next_market_id 613, vault 317, insurance 333, reserved credit 477, budget total 493; slot offsets
/// unchanged. Real-bytes pin `f9_fee_only_bind_records_creator_seed_from_real_wrapper`.
pub const GROUP_INSURANCE_OFF: usize = 333;
/// Header-relative `source_insurance_credit_reserved_total_atoms` (u128 LE): insurance reserved
/// for source credits, not the insurance authority's. Engine 3ce4cbd1 layout dump: 493 (477 since the 083a0d08 port).
pub const GROUP_INS_CREDIT_RESERVED_OFF: usize = 477;
/// Header-relative `insurance_domain_budget_remaining_total` (u128 LE): the BUDGETED slice of
/// insurance, the only part the insurance authority/operator can withdraw (wrapper tags 57/41).
/// Fee legs (protocol / LP / staker reserve / creator), reserved credit and unrouted rent are
/// all outside it (wrapper CloseSlab: `unbudgeted = I - reserved - budget - rent_unrouted`).
/// Engine 3ce4cbd1 layout dump: 509 (493 since the 083a0d08 port).
pub const GROUP_INS_BUDGET_TOTAL_OFF: usize = 493;
/// Header-relative `config.max_market_slots` (u32 LE; `V16ConfigAccount` offset 2 + the 32-byte
/// group id). M-1b: the close-out seed is recorded only on single-asset markets.
/// `offset_of!` against engine 3ce4cbd1: 34.
pub const GROUP_MAX_MARKET_SLOTS_OFF: usize = 34;
/// Header-relative engine `vault` (u128 LE). `offset_of!` against engine 3ce4cbd1: 333 (317 since the 083a0d08 port).
pub const GROUP_VAULT_OFF: usize = 317;
/// `AssetStateV16Account` (first field of the engine slot) offsets, engine 514e416d:
/// `stale_account_count_long` / `_short` (u64 LE). #449 / c030aa40 inserted
/// `raw_basis_sum_{long,short}_q` (+32 B) after `oi_eff_short_q` and before
/// `stored_pos_count_*`, so these sit 32 B later than the 3ce4cbd1 pin (337 / 345).
/// M-1b LOW: a stale K/F cohort carries a hidden loss reservation the stake program
/// cannot compute, so the bind fails closed while either > 0.
pub const ASSET_STALE_COUNT_LONG_OFF: usize = 369;
pub const ASSET_STALE_COUNT_SHORT_OFF: usize = 377;
/// `EngineAssetSlotV16Account` per-domain insurance budget / spent (u128 LE), engine 514e416d.
/// These sit immediately after `AssetStateV16Account`, which grew +32 B for raw_basis_sum
/// (3ce4cbd1 pin was 627 / 643 / 659 / 675). The later +32 B `provider_protection_floor_*`
/// words are appended LAST and do not move these fields.
pub const SLOT_INS_BUDGET_LONG_OFF: usize = 659;
pub const SLOT_INS_BUDGET_SHORT_OFF: usize = 675;
pub const SLOT_INS_SPENT_LONG_OFF: usize = 691;
pub const SLOT_INS_SPENT_SHORT_OFF: usize = 707;
/// `AssetStateV16Account.rent_unrouted_atoms` (u128 LE), the unrouted holding-fee rent every
/// insurance surplus withdrawal excludes. Last field of the asset state, so it ends where the
/// slot's insurance budget begins (field order checked against percolator 3b26c0cc `v16.rs`
/// `AssetStateV16Account` / `EngineAssetSlotV16Account`).
pub const SLOT_RENT_UNROUTED_OFF: usize = SLOT_INS_BUDGET_LONG_OFF - 16;

/// Fixed wrapper-owned region at the start of every asset slot (`Market.wrapper`).
pub const ASSET_ORACLE_WRAPPER_LEN: usize = 1024;
/// `AssetOracleProfileV16.insurance_authority` / `insurance_operator` within the asset's wrapper
/// region (4 x u8, u32, 5 x u16, u8, [u8; 5] = 24 B before them). Real-bytes pin:
/// `closeout_burn_requires_custody_and_rotate_back_clears_seed`.
pub const ASSET_INSURANCE_AUTHORITY_OFF: usize = 24;
pub const ASSET_INSURANCE_OPERATOR_OFF: usize = 56;
/// `AssetOracleProfileV16._padding0[1]` = the Phase 4 `p4_flags` byte (profile +20, after the 18 B of
/// u8/u32/u16 fields and `effective_price_provenance` @18, `lot_exp` @19).
pub const ASSET_P4_FLAGS_OFF: usize = 20;
/// authfreeze-d5d3ee7: p4_flags bit 4 = asset 0's insurance authority + operator are FROZEN (wrapper
/// `constants::P4_FLAG_INSURANCE_AUTH_FROZEN`). Set by a freeze-aware wrapper's InitMarket with both keys =
/// this program's `vault_auth` of the market's pool; never cleared. The wrapper refuses every tag 65 kind 1/2
/// on asset 0, so Rotate (20/22) are dead and Bind (19) only verifies + records the seed.
pub const P4_FLAG_INSURANCE_AUTH_FROZEN: u8 = 1 << 4;
/// `AssetOracleProfileV16.insurance_top_up` within the asset's wrapper region.
pub const ASSET_INSURANCE_TOP_UP_OFF: usize = 496;
/// `AssetControlSequencesV16` within the asset's wrapper region (= profile length).
pub const ASSET_CONTROL_SEQUENCES_OFF: usize = 512;
/// Offsets inside `AssetControlSequencesV16`.
pub const CTRL_BACKING_FEE_LONG_OFF: usize = 8;
pub const CTRL_BACKING_FEE_SHORT_OFF: usize = 16;
pub const CTRL_TRADE_FEE_OFF: usize = 24;
pub const CTRL_AUTHORITY_EPOCH_OFF: usize = 72;

/// Start of asset slot 0 (`Market.wrapper`), directly after the engine header.
pub const ASSET0_WRAPPER_START: usize = MARKET_GROUP_OFF + MARKET_GROUP_LEN;
/// `AssetStateV16.market_id`: first field of the engine slot, which follows the
/// wrapper region. (v2.2 appended 112 B of band/rent state AFTER it; the first
/// field does not move relative to the slot.)
pub const ASSET0_MARKET_ID_OFF: usize = ASSET0_WRAPPER_START + ASSET_ORACLE_WRAPPER_LEN;
pub const ASSET0_INSURANCE_TOP_UP_OFF: usize = ASSET0_WRAPPER_START + ASSET_INSURANCE_TOP_UP_OFF;
pub const ASSET0_P4_FLAGS_OFF: usize = ASSET0_WRAPPER_START + ASSET_P4_FLAGS_OFF;
pub const ASSET0_BACKING_FEE_LONG_OFF: usize =
    ASSET0_WRAPPER_START + ASSET_CONTROL_SEQUENCES_OFF + CTRL_BACKING_FEE_LONG_OFF;
pub const ASSET0_BACKING_FEE_SHORT_OFF: usize =
    ASSET0_WRAPPER_START + ASSET_CONTROL_SEQUENCES_OFF + CTRL_BACKING_FEE_SHORT_OFF;
pub const ASSET0_TRADE_FEE_OFF: usize =
    ASSET0_WRAPPER_START + ASSET_CONTROL_SEQUENCES_OFF + CTRL_TRADE_FEE_OFF;
pub const ASSET0_AUTHORITY_EPOCH_OFF: usize =
    ASSET0_WRAPPER_START + ASSET_CONTROL_SEQUENCES_OFF + CTRL_AUTHORITY_EPOCH_OFF;

/// Market-wide asset-generation frontier (`MarketGroupV16HeaderAccount.next_market_id`).
pub const MARKET_ASSET_GENERATION_FRONTIER_OFF: usize = MARKET_GROUP_OFF + GROUP_NEXT_MARKET_ID_OFF;
/// Engine `mode` byte.
pub const MARKET_MODE_OFF: usize = MARKET_GROUP_OFF + GROUP_MODE_OFF;
/// D8: engine `resolved_slot` (u64 LE), the slot at which the market was resolved: the byte
/// right after `mode` in the same header. Measured against the deployed v2.2 wrapper
/// (6kpg2wi7, VERSION 19): a resolve at slot S leaves 0 -> S here (and nowhere else but the
/// `current_slot` field, which moves on every crank). Pinned by
/// `tests/d8_jit_closeout_e2e.rs::d8_resolved_slot_offset_is_pinned`. Zero while not resolved.
pub const MARKET_RESOLVED_SLOT_OFF: usize = MARKET_GROUP_OFF + GROUP_MODE_OFF + 1;
/// Engine `insurance` balance (u128 LE).
pub const MARKET_INSURANCE_OFF: usize = MARKET_GROUP_OFF + GROUP_INSURANCE_OFF;
pub const MARKET_INS_CREDIT_RESERVED_OFF: usize = MARKET_GROUP_OFF + GROUP_INS_CREDIT_RESERVED_OFF;
pub const MARKET_INS_BUDGET_TOTAL_OFF: usize = MARKET_GROUP_OFF + GROUP_INS_BUDGET_TOTAL_OFF;
pub const MARKET_MAX_MARKET_SLOTS_OFF: usize = MARKET_GROUP_OFF + GROUP_MAX_MARKET_SLOTS_OFF;
pub const MARKET_VAULT_OFF: usize = MARKET_GROUP_OFF + GROUP_VAULT_OFF;
/// Start of asset 0's engine slot (`Market.engine`, after the 1024-byte wrapper region).
pub const ASSET0_ENGINE_SLOT_OFF: usize = ASSET0_MARKET_ID_OFF;
pub const ASSET0_STALE_COUNT_LONG_OFF: usize = ASSET0_ENGINE_SLOT_OFF + ASSET_STALE_COUNT_LONG_OFF;
pub const ASSET0_STALE_COUNT_SHORT_OFF: usize = ASSET0_ENGINE_SLOT_OFF + ASSET_STALE_COUNT_SHORT_OFF;
pub const ASSET0_INS_BUDGET_LONG_OFF: usize = ASSET0_ENGINE_SLOT_OFF + SLOT_INS_BUDGET_LONG_OFF;
pub const ASSET0_INS_BUDGET_SHORT_OFF: usize = ASSET0_ENGINE_SLOT_OFF + SLOT_INS_BUDGET_SHORT_OFF;
pub const ASSET0_INS_SPENT_LONG_OFF: usize = ASSET0_ENGINE_SLOT_OFF + SLOT_INS_SPENT_LONG_OFF;
pub const ASSET0_INS_SPENT_SHORT_OFF: usize = ASSET0_ENGINE_SLOT_OFF + SLOT_INS_SPENT_SHORT_OFF;
pub const ASSET0_RENT_UNROUTED_OFF: usize = ASSET0_ENGINE_SLOT_OFF + SLOT_RENT_UNROUTED_OFF;
pub const ASSET0_INSURANCE_AUTHORITY_OFF: usize = ASSET0_WRAPPER_START + ASSET_INSURANCE_AUTHORITY_OFF;
pub const ASSET0_INSURANCE_OPERATOR_OFF: usize = ASSET0_WRAPPER_START + ASSET_INSURANCE_OPERATOR_OFF;
/// Shortest market account that can hold the engine header (and so the `mode` byte).
pub const MIN_MARKET_ACCOUNT_LEN: usize = MARKET_GROUP_OFF + MARKET_GROUP_LEN;

/// M-4 (AUD-S2-3): `WrapperConfigV16.permissionless_market_init_fee` (u128), config-relative:
/// `marketauth`, `collateral_mint`, `secondary_collateral_mint` (3 x 32 B), then
/// `maintenance_fee_per_slot` (u128), then this field. Non-zero = anyone may append an asset by
/// paying it (wrapper tag 40); zero = only `marketauth`. Pinned on the real wrapper .so by
/// `tests/v22live_s2_3_e2e.rs::m4_pin_permissionless_init_fee_offset_on_real_wrapper` (tag 59
/// writes exactly these 16 bytes).
pub const CONFIG_PERMISSIONLESS_INIT_FEE_OFF: usize = 3 * 32 + 16;
pub const MARKET_PERMISSIONLESS_INIT_FEE_OFF: usize = HEADER_LEN + CONFIG_PERMISSIONLESS_INIT_FEE_OFF;

// ── Value pins. Edit an input above without updating these and the build fails. ──
const _: () = assert!(MARKET_GROUP_OFF == 592);
const _: () = assert!(ASSET0_WRAPPER_START == 1382);
const _: () = assert!(ASSET0_MARKET_ID_OFF == 2406);
const _: () = assert!(ASSET0_AUTHORITY_EPOCH_OFF == 1966);
const _: () = assert!(ASSET0_INSURANCE_TOP_UP_OFF == 1878);
const _: () = assert!(ASSET0_BACKING_FEE_LONG_OFF == 1902);
const _: () = assert!(ASSET0_BACKING_FEE_SHORT_OFF == 1910);
const _: () = assert!(ASSET0_TRADE_FEE_OFF == 1918);
const _: () = assert!(MARKET_ASSET_GENERATION_FRONTIER_OFF == 1205);
const _: () = assert!(MARKET_MODE_OFF == 1250);
const _: () = assert!(MARKET_INSURANCE_OFF == 925);
const _: () = assert!(MARKET_INS_CREDIT_RESERVED_OFF == 1069);
const _: () = assert!(MARKET_INS_BUDGET_TOTAL_OFF == 1085);
const _: () = assert!(MARKET_MAX_MARKET_SLOTS_OFF == 626);
const _: () = assert!(MARKET_VAULT_OFF == 909);
const _: () = assert!(ASSET0_ENGINE_SLOT_OFF == 2406);
const _: () = assert!(ASSET0_STALE_COUNT_LONG_OFF == 2775);
const _: () = assert!(ASSET0_STALE_COUNT_SHORT_OFF == 2783);
const _: () = assert!(ASSET0_INS_BUDGET_LONG_OFF == 3065);
const _: () = assert!(ASSET0_INS_BUDGET_SHORT_OFF == 3081);
const _: () = assert!(ASSET0_INS_SPENT_LONG_OFF == 3097);
const _: () = assert!(ASSET0_INS_SPENT_SHORT_OFF == 3113);
const _: () = assert!(ASSET0_RENT_UNROUTED_OFF == 3049);
const _: () = assert!(GROUP_MAX_MARKET_SLOTS_OFF + 4 <= MARKET_GROUP_LEN);
const _: () = assert!(ASSET0_INSURANCE_AUTHORITY_OFF == 1406);
const _: () = assert!(ASSET0_INSURANCE_OPERATOR_OFF == 1438);
const _: () = assert!(GROUP_INS_BUDGET_TOTAL_OFF + 16 <= MARKET_GROUP_LEN);
const _: () = assert!(ASSET_INSURANCE_OPERATOR_OFF + 32 <= ASSET_INSURANCE_TOP_UP_OFF);
const _: () = assert!(MIN_MARKET_ACCOUNT_LEN == 1382);
const _: () = assert!(MARKET_PERMISSIONLESS_INIT_FEE_OFF == 128);
const _: () = assert!(CONFIG_PERMISSIONLESS_INIT_FEE_OFF + 16 <= WRAPPER_CONFIG_LEN);
// Both header-field reads must lie INSIDE the header they are relative to.
const _: () = assert!(GROUP_NEXT_MARKET_ID_OFF + 8 <= MARKET_GROUP_LEN);
const _: () = assert!(GROUP_MODE_OFF < MARKET_GROUP_LEN);
const _: () = assert!(GROUP_MODE_OFF + 1 + 8 <= MARKET_GROUP_LEN);
const _: () = assert!(GROUP_INSURANCE_OFF + 16 <= MARKET_GROUP_LEN);

/// One wrapper asset slot: the 1024-byte wrapper region + the 1701-byte engine slot
/// (1637 + 32 raw_basis_sum inside AssetState + 32 provider_protection floors appended last).
/// Engine 514e416d / wrapper 30081c90 (and feat/v22-rc23 including tag 126).
pub const MARKET_ASSET_SLOT_LEN: usize = ASSET_ORACLE_WRAPPER_LEN + 1701;
const _: () = assert!(MARKET_ASSET_SLOT_LEN == 2725);
/// Wrapper account kind byte of a market.
const KIND_MARKET: u8 = 1;

/// True iff a market account of `len` bytes is exactly this layout's header + whole asset slots.
/// The upstream 083a0d08 port shrank the engine header 806 -> 790 without a VERSION bump, and
/// engine 514e416d grew each asset slot 2661 -> 2725, still without a VERSION bump. Older
/// VERSION-19 markets are told apart only by length: live db019142 accounts (592 + 806 + n x 2661
/// = 4059 for cap-1) and the #354 header-only pin (592 + 790 + n x 2661 = 4043 for cap-1) never
/// tile this layout, so they are refused instead of being misread.
pub fn market_len_tiles(len: usize) -> bool {
    len >= MIN_MARKET_ACCOUNT_LEN && (len - MIN_MARKET_ACCOUNT_LEN) % MARKET_ASSET_SLOT_LEN == 0
}

/// True iff `data` carries the wrapper magic and EXACTLY the pinned header VERSION, and, for a
/// market account, a length that tiles this layout ([`market_len_tiles`]). Every raw slab reader
/// must call this before touching an offset in this module.
pub fn header_is_pinned(data: &[u8]) -> bool {
    const MAGIC: u64 = 0x5045_5243_5631_3600;
    match (data.get(0..8), data.get(8..10)) {
        (Some(m), Some(v)) => {
            u64::from_le_bytes(m.try_into().unwrap()) == MAGIC
                && u16::from_le_bytes(v.try_into().unwrap()) == WRAPPER_VERSION
                && (data.get(10) != Some(&KIND_MARKET) || market_len_tiles(data.len()))
        }
        _ => false,
    }
}
